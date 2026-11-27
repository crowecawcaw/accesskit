// Copyright 2022 The AccessKit Authors. All rights reserved.
// Licensed under the Apache License, Version 2.0 (found in
// the LICENSE-APACHE file) or the MIT license (found in
// the LICENSE-MIT file), at your option.

use crate::{
    atspi::{ObjectId, cache_path, interfaces::*},
    context::get_or_init_app_context,
    executor::{Executor, Task},
};
use accesskit_atspi_common::{
    DocumentEvent, FullNodeId, NodeIdOrRoot, ObjectEvent, PlatformNode, PlatformRoot, Property,
    WindowEvent,
};
use atspi::{
    Interface, InterfaceSet, ObjectRefOwned,
    events::EventBodyBorrowed,
    proxy::{bus::BusProxy, socket::SocketProxy},
};
use std::{
    env::var,
    sync::{Arc, OnceLock},
};
use zbus::{
    Address, Connection, Result,
    connection::Builder,
    names::{BusName, InterfaceName, MemberName, OwnedUniqueName},
    zvariant::{Str, Value},
};

pub(crate) struct Bus {
    conn: Connection,
    _task: Task<()>,
    socket_proxy: SocketProxy<'static>,
    desktop: Arc<OnceLock<ObjectRefOwned>>,
    published_nodes: PublishedNodes,
}

impl Bus {
    pub(crate) async fn new(
        session_bus: &Connection,
        executor: &Executor<'_>,
    ) -> zbus::Result<Self> {
        let address = match var("AT_SPI_BUS_ADDRESS") {
            Ok(address) if !address.is_empty() => address,
            _ => BusProxy::new(session_bus).await?.get_address().await?,
        };
        let address: Address = address.as_str().try_into()?;
        let conn = Builder::address(address)?
            .internal_executor(false)
            .build()
            .await?;
        let conn_copy = conn.clone();
        let _task = executor.spawn(
            async move {
                loop {
                    conn_copy.executor().tick().await;
                }
            },
            "accesskit_atspi_bus_task",
        );
        let socket_proxy = SocketProxy::new(&conn).await?;
        let mut bus = Bus {
            conn,
            _task,
            socket_proxy,
            desktop: Arc::new(OnceLock::new()),
            published_nodes: PublishedNodes::default(),
        };
        bus.register_root_node().await?;
        Ok(bus)
    }

    fn unique_name(&self) -> &OwnedUniqueName {
        self.conn.unique_name().unwrap()
    }

    async fn register_root_node(&mut self) -> Result<()> {
        let node = PlatformRoot::new(get_or_init_app_context());
        let path = ObjectId::Root.path();

        if self
            .conn
            .object_server()
            .at(path.clone(), ApplicationInterface(node.clone()))
            .await?
        {
            let desktop = self
                .socket_proxy
                .embed(&(self.unique_name().as_str(), ObjectId::Root.path().into()))
                .await?;
            let _ = self.desktop.set(desktop);

            self.register_interface(
                &path,
                CollectionInterface::new(
                    self.unique_name().to_owned(),
                    CollectionTarget::Root(node.clone()),
                    Arc::clone(&self.published_nodes),
                ),
            )
            .await?;

            self.conn
                .object_server()
                .at(
                    path,
                    RootAccessibleInterface::new(
                        self.unique_name().to_owned(),
                        node.clone(),
                        Arc::clone(&self.desktop),
                    ),
                )
                .await?;

            self.conn
                .object_server()
                .at(
                    cache_path(),
                    CacheInterface::new(
                        self.unique_name().to_owned(),
                        node,
                        Arc::clone(&self.desktop),
                    ),
                )
                .await?;
        }

        Ok(())
    }

    pub(crate) async fn register_interfaces(
        &self,
        node: PlatformNode,
        new_interfaces: InterfaceSet,
    ) -> zbus::Result<()> {
        let path = ObjectId::from(&node).path();
        let bus_name = self.unique_name().to_owned();
        let registered_accessible = if new_interfaces.contains(Interface::Accessible) {
            self.register_interface(
                &path,
                NodeAccessibleInterface::new(bus_name.clone(), node.clone()),
            )
            .await?
        } else {
            false
        };
        if new_interfaces.contains(Interface::Action) {
            self.register_interface(&path, ActionInterface::new(node.clone()))
                .await?;
        }
        if new_interfaces.contains(Interface::Collection) {
            self.register_interface(
                &path,
                CollectionInterface::new(
                    bus_name.clone(),
                    CollectionTarget::Node(node.clone()),
                    Arc::clone(&self.published_nodes),
                ),
            )
            .await?;
        }
        if new_interfaces.contains(Interface::Component) {
            self.register_interface(
                &path,
                ComponentInterface::new(bus_name.clone(), node.clone()),
            )
            .await?;
        }
        if new_interfaces.contains(Interface::Document) {
            self.register_interface(&path, DocumentInterface::new(node.clone()))
                .await?;
        }
        if new_interfaces.contains(Interface::EditableText) {
            self.register_interface(&path, EditableTextInterface::new(node.clone()))
                .await?;
        }
        if new_interfaces.contains(Interface::Hyperlink) {
            self.register_interface(
                &path,
                HyperlinkInterface::new(bus_name.clone(), node.clone()),
            )
            .await?;
        }
        if new_interfaces.contains(Interface::Image) {
            self.register_interface(&path, ImageInterface::new(node.clone()))
                .await?;
        }
        if new_interfaces.contains(Interface::Selection) {
            self.register_interface(
                &path,
                SelectionInterface::new(bus_name.clone(), node.clone()),
            )
            .await?;
        }
        if new_interfaces.contains(Interface::Text) {
            self.register_interface(&path, TextInterface::new(node.clone()))
                .await?;
        }
        if new_interfaces.contains(Interface::Value) {
            self.register_interface(&path, ValueInterface::new(node.clone()))
                .await?;
        }

        // Tree updates run ahead of this queue. Collection can return an
        // object only after the bus has finished registering its interfaces.
        if registered_accessible {
            self.published_nodes
                .write()
                .unwrap()
                .insert((node.adapter_id(), node.id()));
        }

        Ok(())
    }

    async fn register_interface<T>(&self, path: &str, interface: T) -> Result<bool>
    where
        T: zbus::object_server::Interface,
    {
        map_or_ignoring_recoverable_error(
            self.conn.object_server().at(path, interface).await,
            false,
            |result| result,
        )
    }

    pub(crate) async fn unregister_interfaces(
        &self,
        adapter_id: usize,
        node_id: FullNodeId,
        old_interfaces: InterfaceSet,
    ) -> zbus::Result<()> {
        let path = ObjectId::Node {
            adapter: adapter_id,
            node: node_id,
        }
        .path();
        if old_interfaces.contains(Interface::Accessible)
            || old_interfaces.contains(Interface::Collection)
        {
            self.published_nodes
                .write()
                .unwrap()
                .remove(&(adapter_id, node_id));
        }
        if old_interfaces.contains(Interface::Accessible) {
            self.unregister_interface::<NodeAccessibleInterface>(&path)
                .await?;
        }
        if old_interfaces.contains(Interface::Action) {
            self.unregister_interface::<ActionInterface>(&path).await?;
        }
        if old_interfaces.contains(Interface::Collection) {
            self.unregister_interface::<CollectionInterface>(&path)
                .await?;
        }
        if old_interfaces.contains(Interface::Component) {
            self.unregister_interface::<ComponentInterface>(&path)
                .await?;
        }
        if old_interfaces.contains(Interface::Document) {
            self.unregister_interface::<DocumentInterface>(&path)
                .await?;
        }
        if old_interfaces.contains(Interface::EditableText) {
            self.unregister_interface::<EditableTextInterface>(&path)
                .await?;
        }
        if old_interfaces.contains(Interface::Hyperlink) {
            self.unregister_interface::<HyperlinkInterface>(&path)
                .await?;
        }
        if old_interfaces.contains(Interface::Image) {
            self.unregister_interface::<ImageInterface>(&path).await?;
        }
        if old_interfaces.contains(Interface::Selection) {
            self.unregister_interface::<SelectionInterface>(&path)
                .await?;
        }
        if old_interfaces.contains(Interface::Text) {
            self.unregister_interface::<TextInterface>(&path).await?;
        }
        if old_interfaces.contains(Interface::Value) {
            self.unregister_interface::<ValueInterface>(&path).await?;
        }

        Ok(())
    }

    async fn unregister_interface<T>(&self, path: &str) -> Result<bool>
    where
        T: zbus::object_server::Interface,
    {
        map_or_ignoring_recoverable_error(
            self.conn.object_server().remove::<T, _>(path).await,
            false,
            |result| result,
        )
    }

    pub(crate) async fn emit_object_event(
        &self,
        adapter_id: usize,
        target: NodeIdOrRoot,
        event: ObjectEvent,
    ) -> Result<()> {
        let target = match target {
            NodeIdOrRoot::Node(node) => ObjectId::Node {
                adapter: adapter_id,
                node,
            },
            NodeIdOrRoot::Root => ObjectId::Root,
        };
        let interface = "org.a11y.atspi.Event.Object";
        let signal = match event {
            ObjectEvent::ActiveDescendantChanged(_) => "ActiveDescendantChanged",
            ObjectEvent::Announcement(_, _) => "Announcement",
            ObjectEvent::BoundsChanged(_) => "BoundsChanged",
            ObjectEvent::CaretMoved(_) => "TextCaretMoved",
            ObjectEvent::ChildAdded(_, _) | ObjectEvent::ChildRemoved(_) => "ChildrenChanged",
            ObjectEvent::PropertyChanged(_) => "PropertyChange",
            ObjectEvent::SelectionChanged => "SelectionChanged",
            ObjectEvent::StateChanged(_, _) => "StateChanged",
            ObjectEvent::TextInserted { .. } | ObjectEvent::TextRemoved { .. } => "TextChanged",
            ObjectEvent::TextSelectionChanged => "TextSelectionChanged",
        };
        match event {
            ObjectEvent::ActiveDescendantChanged(child) => {
                let child = ObjectId::Node {
                    adapter: adapter_id,
                    node: child,
                };
                let mut body = EventBodyBorrowed::default();
                body.any_data = child.to_address(self.unique_name().inner()).into();
                self.emit_event(target, interface, signal, body).await
            }
            ObjectEvent::Announcement(message, politeness) => {
                let mut body = EventBodyBorrowed::default();
                body.detail1 = politeness as i32;
                body.any_data = message.into();
                self.emit_event(target, interface, signal, body).await
            }
            ObjectEvent::BoundsChanged(bounds) => {
                let mut body = EventBodyBorrowed::default();
                body.any_data = Value::from(bounds);
                self.emit_event(target, interface, signal, body).await
            }
            ObjectEvent::CaretMoved(offset) => {
                let mut body = EventBodyBorrowed::default();
                body.detail1 = offset;
                self.emit_event(target, interface, signal, body).await
            }
            ObjectEvent::ChildAdded(index, child) => {
                let child = ObjectId::Node {
                    adapter: adapter_id,
                    node: child,
                };
                let mut body = EventBodyBorrowed::default();
                body.kind = "add";
                body.detail1 = index as i32;
                body.any_data = child.to_address(self.unique_name().inner()).into();
                self.emit_event(target, interface, signal, body).await
            }
            ObjectEvent::ChildRemoved(child) => {
                let child = ObjectId::Node {
                    adapter: adapter_id,
                    node: child,
                };
                let mut body = EventBodyBorrowed::default();
                body.kind = "remove";
                body.detail1 = -1;
                body.any_data = child.to_address(self.unique_name().inner()).into();
                self.emit_event(target, interface, signal, body).await
            }
            ObjectEvent::PropertyChanged(property) => {
                let mut body = EventBodyBorrowed::default();
                body.kind = match property {
                    Property::Name(_) => "accessible-name",
                    Property::Description(_) => "accessible-description",
                    Property::Parent(_) => "accessible-parent",
                    Property::Role(_) => "accessible-role",
                    Property::Value(_) => "accessible-value",
                };
                body.any_data = match property {
                    Property::Name(value) => Str::from(value).into(),
                    Property::Description(value) => Str::from(value).into(),
                    Property::Parent(parent) => {
                        let parent = match parent {
                            NodeIdOrRoot::Node(node) => ObjectId::Node {
                                adapter: adapter_id,
                                node,
                            },
                            NodeIdOrRoot::Root => ObjectId::Root,
                        };
                        parent.to_address(self.unique_name().inner()).into()
                    }
                    Property::Role(value) => Value::U32(value as u32),
                    Property::Value(value) => Value::F64(value),
                };
                self.emit_event(target, interface, signal, body).await
            }
            ObjectEvent::SelectionChanged => {
                self.emit_event(target, interface, signal, EventBodyBorrowed::default())
                    .await
            }
            ObjectEvent::StateChanged(state, value) => {
                let mut body = EventBodyBorrowed::default();
                body.kind = state.to_static_str();
                body.detail1 = value as i32;
                self.emit_event(target, interface, signal, body).await
            }
            ObjectEvent::TextInserted {
                start_index,
                length,
                content,
            } => {
                let mut body = EventBodyBorrowed::default();
                body.kind = "insert";
                body.detail1 = start_index;
                body.detail2 = length;
                body.any_data = content.into();
                self.emit_event(target, interface, signal, body).await
            }
            ObjectEvent::TextRemoved {
                start_index,
                length,
                content,
            } => {
                let mut body = EventBodyBorrowed::default();
                body.kind = "delete";
                body.detail1 = start_index;
                body.detail2 = length;
                body.any_data = content.into();
                self.emit_event(target, interface, signal, body).await
            }
            ObjectEvent::TextSelectionChanged => {
                self.emit_event(target, interface, signal, EventBodyBorrowed::default())
                    .await
            }
        }
    }

    pub(crate) async fn emit_window_event(
        &self,
        adapter_id: usize,
        target: FullNodeId,
        window_name: String,
        event: WindowEvent,
    ) -> Result<()> {
        let target = ObjectId::Node {
            adapter: adapter_id,
            node: target,
        };
        let signal = match event {
            WindowEvent::Activated => "Activate",
            WindowEvent::Deactivated => "Deactivate",
        };
        let mut body = EventBodyBorrowed::default();
        body.any_data = window_name.into();
        self.emit_event(target, "org.a11y.atspi.Event.Window", signal, body)
            .await
    }

    pub(crate) async fn emit_document_event(
        &self,
        adapter_id: usize,
        target: FullNodeId,
        event: DocumentEvent,
    ) -> Result<()> {
        let target = ObjectId::Node {
            adapter: adapter_id,
            node: target,
        };
        let signal = match event {
            DocumentEvent::LoadComplete => "LoadComplete",
        };
        self.emit_event(
            target,
            "org.a11y.atspi.Event.Document",
            signal,
            EventBodyBorrowed::default(),
        )
        .await
    }

    pub(crate) async fn emit_cache_add(&self, node: PlatformNode) -> Result<()> {
        let Ok(item) = cache_item_for_node(self.unique_name().inner(), &node) else {
            return Ok(());
        };
        self.emit_cache_signal("AddAccessible", &item).await
    }

    pub(crate) async fn emit_cache_remove(
        &self,
        adapter_id: usize,
        node_id: FullNodeId,
    ) -> Result<()> {
        let reference = object_ref(
            self.unique_name().inner(),
            ObjectId::Node {
                adapter: adapter_id,
                node: node_id,
            },
        );
        self.emit_cache_signal("RemoveAccessible", &reference).await
    }

    async fn emit_cache_signal<B>(&self, signal_name: &str, body: &B) -> Result<()>
    where
        B: serde::Serialize + zbus::zvariant::Type,
    {
        map_or_ignoring_recoverable_error(
            self.conn
                .emit_signal(
                    Option::<BusName>::None,
                    cache_path(),
                    InterfaceName::from_str_unchecked("org.a11y.atspi.Cache"),
                    MemberName::from_str_unchecked(signal_name),
                    &(body,),
                )
                .await,
            (),
            |_| (),
        )
    }

    async fn emit_event(
        &self,
        target: ObjectId,
        interface: &str,
        signal_name: &str,
        body: EventBodyBorrowed<'_>,
    ) -> Result<()> {
        map_or_ignoring_recoverable_error(
            self.conn
                .emit_signal(
                    Option::<BusName>::None,
                    target.path(),
                    InterfaceName::from_str_unchecked(interface),
                    MemberName::from_str_unchecked(signal_name),
                    &body,
                )
                .await,
            (),
            |_| (),
        )
    }
}

pub(crate) fn zbus_error_is_unrecoverable(error: &zbus::Error) -> bool {
    matches!(
        error,
        zbus::Error::InterfaceExists(..) | zbus::Error::MissingParameter(..)
    )
}

pub(crate) fn map_or_ignoring_recoverable_error<T, U, F>(
    result: zbus::Result<T>,
    default: U,
    f: F,
) -> zbus::Result<U>
where
    F: FnOnce(T) -> U,
{
    match result {
        Ok(result) => Ok(f(result)),
        Err(error) if zbus_error_is_unrecoverable(&error) => Err(error),
        Err(_) => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use accesskit::{
        ActionHandler, ActionRequest, Node, NodeId, Role, TreeId, TreeInfo, TreeUpdate,
    };
    use accesskit_atspi_common::{
        Adapter, AdapterCallback, AppContext, CollectionMatchRule, Event, WindowBounds,
    };
    use atspi::{MatchType, Role as AtspiRole, SortOrder};
    use futures_lite::future::zip;
    use zbus::{Proxy, zvariant::OwnedObjectPath};

    struct NoOp;

    impl AdapterCallback for NoOp {
        fn register_interfaces(&self, _: &Adapter, _: FullNodeId, _: InterfaceSet) {}
        fn unregister_interfaces(&self, _: &Adapter, _: FullNodeId, _: InterfaceSet) {}
        fn emit_event(&self, _: &Adapter, _: Event) {}
    }

    impl ActionHandler for NoOp {
        fn do_action(&mut self, _: ActionRequest) {}
    }

    fn window(children: Vec<NodeId>) -> (NodeId, Node) {
        let mut window = Node::new(Role::Window);
        window.set_children(children);
        (NodeId(0), window)
    }

    async fn matches(proxy: &Proxy<'_>, count: i32) -> Vec<(String, OwnedObjectPath)> {
        let role = AtspiRole::Heading as usize;
        let mut roles = vec![0; role / 32 + 1];
        roles[role / 32] = 1 << (role % 32);
        let rule = CollectionMatchRule {
            roles,
            roles_match: MatchType::Any,
            ..Default::default()
        };
        proxy
            .call("GetMatches", &(rule, SortOrder::Canonical, count, true))
            .await
            .unwrap()
    }

    #[test]
    #[ignore = "requires a D-Bus session (run with dbus-run-session)"]
    fn collection_during_node_publication() {
        crate::util::block_on(check_collection_during_node_publication());
    }

    async fn check_collection_during_node_publication() {
        let conn = Connection::session().await.unwrap();
        let bus = Bus {
            socket_proxy: SocketProxy::new(&conn).await.unwrap(),
            conn,
            _task: Executor::new().spawn(std::future::pending(), "unused_test_task"),
            desktop: Arc::default(),
            published_nodes: PublishedNodes::default(),
        };
        let app = AppContext::new(None);
        let mut adapter = Adapter::new(
            &app,
            NoOp,
            TreeUpdate {
                nodes: vec![
                    window(vec![NodeId(1)]),
                    (NodeId(1), Node::new(Role::Heading)),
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
        let stable = adapter.platform_node(root.child_at_index(0).unwrap().unwrap());
        let target_path = ObjectId::from(&root).path();
        let stable_path = ObjectId::from(&stable).path();
        bus.register_interfaces(root.clone(), root.interfaces().unwrap())
            .await
            .unwrap();
        bus.register_interfaces(stable.clone(), stable.interfaces().unwrap())
            .await
            .unwrap();
        let app_path = ObjectId::Root.path();
        bus.register_interface(
            &app_path,
            CollectionInterface::new(
                bus.unique_name().clone(),
                CollectionTarget::Root(adapter.platform_root()),
                Arc::clone(&bus.published_nodes),
            ),
        )
        .await
        .unwrap();

        let client = Connection::session().await.unwrap();
        let service_name = bus.unique_name().as_str();
        let window_proxy = Proxy::new(
            &client,
            service_name,
            target_path.as_str(),
            "org.a11y.atspi.Collection",
        )
        .await
        .unwrap();
        let application = Proxy::new(
            &client,
            service_name,
            app_path.as_str(),
            "org.a11y.atspi.Collection",
        )
        .await
        .unwrap();
        let stable_ref = (service_name.to_owned(), stable_path);

        for _ in 0..4 {
            // Reuse IDs to catch publication entries left behind after removal.
            let mut children: Vec<_> = (2..34).map(NodeId).collect();
            let mut nodes: Vec<_> = children
                .iter()
                .map(|&id| (id, Node::new(Role::Heading)))
                .collect();
            children.push(NodeId(1));
            nodes.push(window(children));
            adapter.update(TreeUpdate {
                nodes,
                tree: None,
                tree_id: TreeId::ROOT,
                focus: NodeId(0),
            });

            let added: Vec<_> = (0..32)
                .map(|i| adapter.platform_node(root.child_at_index(i).unwrap().unwrap()))
                .collect();
            let added_paths: Vec<_> = added
                .iter()
                .map(|node| ObjectId::from(node).path())
                .collect();

            // The producer has committed the update. Hold back its queued D-Bus
            // registrations to make the otherwise timing-dependent gap reproducible.
            for proxy in [&window_proxy, &application] {
                for count in [0, 1] {
                    assert_eq!(
                        matches(proxy, count).await,
                        std::slice::from_ref(&stable_ref)
                    );
                }
            }

            let register = async {
                for node in &added {
                    bus.register_interfaces(node.clone(), node.interfaces().unwrap())
                        .await
                        .unwrap();
                    futures_lite::future::yield_now().await;
                }
            };
            let query = async {
                for _ in 0..8 {
                    for proxy in [&window_proxy, &application] {
                        let results = matches(proxy, 0).await;
                        assert_eq!(results.last(), Some(&stable_ref));
                        for (name, path) in results {
                            // This batch stays in the tree until all probes finish.
                            // An unusable address here cannot be a subsequent removal.
                            let accessible = Proxy::new(
                                &client,
                                name.as_str(),
                                path.as_str(),
                                "org.a11y.atspi.Accessible",
                            )
                            .await
                            .unwrap();
                            assert_eq!(
                                accessible
                                    .call::<_, _, AtspiRole>("GetRole", &())
                                    .await
                                    .unwrap(),
                                AtspiRole::Heading
                            );
                        }
                    }
                }
            };
            zip(register, query).await;
            let expected: Vec<_> = added_paths
                .into_iter()
                .map(|path| (service_name.to_owned(), path))
                .chain(std::iter::once(stable_ref.clone()))
                .collect();
            assert_eq!(matches(&window_proxy, 0).await, expected);
            assert_eq!(matches(&application, 1).await, expected[..1]);

            adapter.update(TreeUpdate {
                nodes: vec![window(vec![NodeId(1)])],
                tree: None,
                tree_id: TreeId::ROOT,
                focus: NodeId(0),
            });
            assert_eq!(
                matches(&window_proxy, 0).await,
                std::slice::from_ref(&stable_ref)
            );
            for node in added {
                bus.unregister_interfaces(
                    node.adapter_id(),
                    node.id(),
                    InterfaceSet::new(Interface::Accessible | Interface::Collection),
                )
                .await
                .unwrap();
            }
        }
    }
}
