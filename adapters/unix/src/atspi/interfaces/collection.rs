// Copyright 2026 The AccessKit Authors. All rights reserved.
// Licensed under the Apache License, Version 2.0 (found in
// the LICENSE-APACHE file) or the MIT license (found in
// the LICENSE-MIT file), at your option.

use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
};

use accesskit_atspi_common::{
    CollectionMatchRule, CollectionQuery, FullNodeId, PlatformNode, PlatformRoot,
};
use atspi::SortOrder;
use zbus::{fdo, interface, names::OwnedUniqueName};

use super::map_root_error;
use crate::atspi::{ObjectId, OwnedObjectAddress};

pub(crate) type PublishedNodes = Arc<RwLock<HashSet<(usize, FullNodeId)>>>;

pub(crate) struct CollectionInterface {
    bus_name: OwnedUniqueName,
    target: CollectionTarget,
    published_nodes: PublishedNodes,
}

pub(crate) enum CollectionTarget {
    Node(PlatformNode),
    Root(PlatformRoot),
}

impl CollectionInterface {
    pub fn new(
        bus_name: OwnedUniqueName,
        target: CollectionTarget,
        published_nodes: PublishedNodes,
    ) -> Self {
        Self {
            bus_name,
            target,
            published_nodes,
        }
    }
}

#[interface(name = "org.a11y.atspi.Collection")]
impl CollectionInterface {
    // Expose GetMatches for structural navigation. The other Collection
    // methods are intentionally omitted from introspection.
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        1
    }

    fn get_matches(
        &self,
        rule: CollectionMatchRule,
        sortby: SortOrder,
        count: i32,
        traverse: bool,
    ) -> fdo::Result<Vec<OwnedObjectAddress>> {
        let query = CollectionQuery::new(rule, sortby, count, traverse)
            .map_err(|error| fdo::Error::InvalidArgs(error.into()))?;
        let address = |adapter, node| ObjectId::Node { adapter, node }.to_address(&self.bus_name);
        let published = self.published_nodes.read().unwrap();
        let is_available = |adapter, node| published.contains(&(adapter, node));
        match &self.target {
            CollectionTarget::Node(node) => Ok(node
                .collection_matches_where(&query, |id| is_available(node.adapter_id(), id))
                .map_err(|error| crate::util::map_error_from_node(node, error))?
                .into_iter()
                .map(|id| address(node.adapter_id(), id))
                .collect()),
            CollectionTarget::Root(root) => Ok(root
                .collection_matches_where(&query, is_available)
                .map_err(map_root_error)?
                .into_iter()
                .map(|(adapter, id)| address(adapter, id))
                .collect()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use accesskit::{
        ActionHandler, ActionRequest, Node, NodeId, Role, TreeId, TreeInfo, TreeUpdate,
    };
    use accesskit_atspi_common::{
        Adapter, AdapterCallback, AppContext, Event, FullNodeId, WindowBounds,
    };
    use atspi::{InterfaceSet, Role as AtspiRole};
    use std::collections::HashMap;

    struct NoOp;

    impl AdapterCallback for NoOp {
        fn register_interfaces(&self, _: &Adapter, _: FullNodeId, _: InterfaceSet) {}
        fn unregister_interfaces(&self, _: &Adapter, _: FullNodeId, _: InterfaceSet) {}
        fn emit_event(&self, _: &Adapter, _: Event) {}
    }

    impl ActionHandler for NoOp {
        fn do_action(&mut self, _: ActionRequest) {}
    }

    type WireRule = (
        Vec<i32>,
        i32,
        HashMap<String, String>,
        i32,
        Vec<i32>,
        i32,
        Vec<String>,
        i32,
        bool,
    );

    fn wire_rule() -> WireRule {
        let role = AtspiRole::Heading as usize;
        let mut roles = vec![0i32; 5];
        roles[role / 32] = 1 << (role % 32);
        (
            vec![0, 0],
            1,
            HashMap::new(),
            1,
            roles,
            2,
            vec!["Accessible".into()],
            1,
            false,
        )
    }

    #[test]
    fn decodes_libatspi_match_rule_signature() {
        let message = zbus::Message::method_call("/test", "GetMatches")
            .unwrap()
            .build(&(wire_rule(), 1u32, 0i32, true))
            .unwrap();
        assert_eq!(
            message.body().signature().to_string_no_parens(),
            "(aiia{ss}iaiiasib)uib"
        );
        let (rule, sort, count, traverse): (CollectionMatchRule, SortOrder, i32, bool) =
            message.body().deserialize().unwrap();
        assert_eq!(rule.roles, wire_rule().4);
        assert_eq!(rule.interfaces, ["Accessible"]);
        assert!(CollectionQuery::new(rule.clone(), sort, count, traverse).is_ok());
        assert!(CollectionQuery::new(rule.clone(), SortOrder::Flow, count, traverse).is_err());
        assert!(CollectionQuery::new(rule, sort, -1, traverse).is_err());
    }

    #[test]
    #[ignore = "requires a D-Bus session (run with dbus-run-session)"]
    fn collection_get_matches_over_dbus() {
        futures_lite::future::block_on(check_get_matches());
    }

    async fn check_get_matches() {
        use zbus::{Connection, Proxy};

        let mut window = Node::new(Role::Window);
        window.set_children(vec![NodeId(1), NodeId(2)]);
        let app = AppContext::new(None);
        let adapter = Adapter::new(
            &app,
            NoOp,
            TreeUpdate {
                nodes: vec![
                    (NodeId(0), window),
                    (NodeId(1), Node::new(Role::Button)),
                    (NodeId(2), Node::new(Role::Heading)),
                ],
                tree: Some(TreeInfo::new(NodeId(0))),
                tree_id: TreeId::ROOT,
                focus: NodeId(0),
            },
            true,
            WindowBounds::default(),
            NoOp,
        );
        let root = adapter.platform_node(adapter.root_id());
        let heading = root.child_at_index(1).unwrap().unwrap();
        let published = Arc::new(RwLock::new(HashSet::from([
            (root.adapter_id(), root.id()),
            (root.adapter_id(), heading),
        ])));
        let service = Connection::session().await.unwrap();
        let bus_name = service.unique_name().unwrap().to_owned();
        let path = ObjectId::from(&root).path();
        service
            .object_server()
            .at(
                path.as_str(),
                CollectionInterface::new(
                    bus_name.clone(),
                    CollectionTarget::Node(root.clone()),
                    Arc::clone(&published),
                ),
            )
            .await
            .unwrap();
        service
            .object_server()
            .at(
                ObjectId::Root.path().as_str(),
                CollectionInterface::new(
                    bus_name.clone(),
                    CollectionTarget::Root(adapter.platform_root()),
                    published,
                ),
            )
            .await
            .unwrap();
        let client = Connection::session().await.unwrap();
        let proxy = Proxy::new(
            &client,
            bus_name.as_str(),
            path.as_str(),
            "org.a11y.atspi.Collection",
        )
        .await
        .unwrap();
        assert_eq!(proxy.get_property::<u32>("version").await.unwrap(), 1);
        // Decode the reply as raw object references, independently of the server type.
        let matches: Vec<(String, zbus::zvariant::OwnedObjectPath)> = proxy
            .call("GetMatches", &(wire_rule(), 1u32, 1i32, true))
            .await
            .unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].0, bus_name.as_str());
        assert_eq!(
            matches[0].1,
            ObjectId::Node {
                adapter: root.adapter_id(),
                node: heading
            }
            .path()
        );
        let application_path = ObjectId::Root.path();
        let application = Proxy::new(
            &client,
            bus_name.as_str(),
            application_path.as_str(),
            "org.a11y.atspi.Collection",
        )
        .await
        .unwrap();
        let nested: Vec<(String, zbus::zvariant::OwnedObjectPath)> = application
            .call("GetMatches", &(wire_rule(), 1u32, 0i32, true))
            .await
            .unwrap();
        assert_eq!(nested, matches);
        let direct: Vec<(String, zbus::zvariant::OwnedObjectPath)> = application
            .call("GetMatches", &(wire_rule(), 1u32, 0i32, false))
            .await
            .unwrap();
        assert!(direct.is_empty());

        for (sort, count) in [(0u32, 0i32), (2, 0), (3, 0), (5, 0), (6, 0), (1, -1)] {
            let error = proxy
                .call_method("GetMatches", &(wire_rule(), sort, count, true))
                .await
                .unwrap_err();
            assert!(matches!(error, zbus::Error::MethodError(name, ..)
                if name.as_str() == "org.freedesktop.DBus.Error.InvalidArgs"));
        }
        let mut unknown_mode = wire_rule();
        unknown_mode.5 = 99;
        for call in [
            proxy
                .call_method("GetMatches", &(unknown_mode, 1u32, 0i32, true))
                .await,
            proxy
                .call_method("GetMatches", &(wire_rule(), 99u32, 0i32, true))
                .await,
            proxy.call_method("GetMatches", &()).await,
        ] {
            assert!(matches!(call, Err(zbus::Error::MethodError(..))));
        }
        for method in ["GetActiveDescendant", "GetMatchesFrom", "GetMatchesTo"] {
            let result = proxy.call_method(method, &()).await;
            assert!(matches!(result, Err(zbus::Error::MethodError(name, ..))
                if name.as_str() == "org.freedesktop.DBus.Error.UnknownMethod"));
        }
    }
}
