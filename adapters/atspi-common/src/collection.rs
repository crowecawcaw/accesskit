// Copyright 2026 The AccessKit Authors. All rights reserved.
// Licensed under the Apache License, Version 2.0 (found in
// the LICENSE-APACHE file) or the MIT license (found in
// the LICENSE-MIT file), at your option.

use std::collections::HashMap;

use accesskit_consumer::{FullNodeId, NodeRef};
use atspi_common::{Interface, InterfaceSet, MatchType, SortOrder};
use serde::{Deserialize, Serialize};
use zvariant::Type;

use crate::{PlatformNode, PlatformRoot, Result, filters::filter, node::NodeWrapper};

/// The wire representation of an AT-SPI Collection match rule.
/// Roles and states use signed 32-bit words, with the least significant word first.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Type)]
pub struct CollectionMatchRule {
    pub states: Vec<i32>,
    #[serde(with = "match_type")]
    pub states_match: MatchType,
    pub attributes: HashMap<String, String>,
    #[serde(with = "match_type")]
    pub attributes_match: MatchType,
    pub roles: Vec<i32>,
    #[serde(with = "match_type")]
    pub roles_match: MatchType,
    pub interfaces: Vec<String>,
    #[serde(with = "match_type")]
    pub interfaces_match: MatchType,
    pub invert: bool,
}

// The protocol uses signed integers for match types. Serde's default enum
// representation cannot decode these as numeric discriminants in zvariant.
mod match_type {
    use atspi_common::MatchType;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub(super) fn serialize<S: Serializer>(
        mode: &MatchType,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_i32(*mode as i32)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<MatchType, D::Error> {
        match i32::deserialize(deserializer)? {
            0 => Ok(MatchType::Invalid),
            1 => Ok(MatchType::All),
            2 => Ok(MatchType::Any),
            3 => Ok(MatchType::NA),
            4 => Ok(MatchType::Empty),
            _ => Err(D::Error::custom("Unknown AT-SPI Collection match type")),
        }
    }
}

fn matches_items(
    mode: MatchType,
    actual_is_empty: bool,
    mut requested: impl Iterator<Item = bool>,
) -> bool {
    match mode {
        MatchType::Invalid => true,
        MatchType::All => requested.all(|matched| matched),
        // Existing AT-SPI clients can use Any with an empty criterion.
        MatchType::Any => requested
            .next()
            .is_none_or(|first| first || requested.any(|matched| matched)),
        MatchType::NA => !requested.any(|matched| matched),
        MatchType::Empty => match requested.next() {
            None => actual_is_empty,
            Some(first) => first && requested.all(|matched| matched),
        },
    }
}

fn matches_bits(
    mode: MatchType,
    requested: &[i32],
    actual_is_empty: bool,
    actual_word: impl Fn(usize) -> u32,
) -> bool {
    let words = requested.iter().enumerate().filter(|(_, word)| **word != 0);
    matches_items(
        mode,
        actual_is_empty,
        words.map(|(index, word)| {
            let mask = *word as u32;
            let overlap = actual_word(index) & mask;
            match mode {
                MatchType::Any | MatchType::NA => overlap != 0,
                _ => overlap == mask,
            }
        }),
    )
}

fn interface_from_name(name: &str) -> Option<Interface> {
    let name = name.strip_prefix("org.a11y.atspi.").unwrap_or(name);
    // Collection rules also accept short names, as used by libatspi clients.
    [
        ("Accessible", Interface::Accessible),
        ("Action", Interface::Action),
        ("Application", Interface::Application),
        ("Collection", Interface::Collection),
        ("Component", Interface::Component),
        ("Document", Interface::Document),
        ("EditableText", Interface::EditableText),
        ("Hyperlink", Interface::Hyperlink),
        ("Image", Interface::Image),
        ("Selection", Interface::Selection),
        ("Text", Interface::Text),
        ("Value", Interface::Value),
    ]
    .into_iter()
    .find_map(|(short_name, interface)| short_name.eq_ignore_ascii_case(name).then_some(interface))
}

/// A validated GetMatches query, evaluated against the exposed AT-SPI tree.
pub struct CollectionQuery {
    rule: CollectionMatchRule,
    interfaces: Vec<Option<Interface>>,
    reverse: bool,
    limit: usize,
    traverse: bool,
}

impl CollectionQuery {
    pub fn new(
        rule: CollectionMatchRule,
        sort: SortOrder,
        count: i32,
        traverse: bool,
    ) -> std::result::Result<Self, &'static str> {
        let reverse = match sort {
            SortOrder::Canonical => false,
            SortOrder::ReverseCanonical => true,
            _ => return Err("Unsupported Collection sort order"),
        };
        let limit = usize::try_from(count).map_err(|_| "Count must be nonnegative")?;
        let interfaces = rule
            .interfaces
            .iter()
            .map(|name| interface_from_name(name))
            .collect();
        Ok(Self {
            rule,
            interfaces,
            reverse,
            limit,
            traverse,
        })
    }

    fn matches(&self, node: NodeRef<'_>, window_focused: bool) -> bool {
        let node = NodeWrapper(&node);
        let rule = &self.rule;
        let role = node.role() as usize;
        let roles_match = matches_bits(rule.roles_match, &rule.roles, false, |index| {
            if index == role / 32 {
                1 << (role % 32)
            } else {
                0
            }
        });
        (roles_match
            && self.states_match(&node, window_focused)
            && self.interfaces_match(&node)
            && self.attributes_match(&node))
            ^ rule.invert
    }

    fn states_match(&self, node: &NodeWrapper<'_>, window_focused: bool) -> bool {
        let rule = &self.rule;
        if rule.states_match == MatchType::Invalid
            || (rule.states_match != MatchType::Empty && rule.states.iter().all(|word| *word == 0))
        {
            return true;
        }
        let bits = node.state(window_focused).bits();
        matches_bits(
            rule.states_match,
            &rule.states,
            bits == 0,
            |index| match index {
                0 => bits as u32,
                1 => (bits >> 32) as u32,
                _ => 0,
            },
        )
    }

    fn interfaces_match(&self, node: &NodeWrapper<'_>) -> bool {
        let mode = self.rule.interfaces_match;
        if self.interfaces.is_empty() {
            // Every exposed node implements Accessible.
            return mode != MatchType::Empty;
        }
        if mode == MatchType::Invalid {
            return true;
        }
        let actual: InterfaceSet = node.interfaces();
        matches_items(
            mode,
            false,
            self.interfaces
                .iter()
                .map(|iface| iface.is_some_and(|iface| actual.contains(iface))),
        )
    }

    fn attributes_match(&self, node: &NodeWrapper<'_>) -> bool {
        let rule = &self.rule;
        if rule.attributes_match == MatchType::Invalid
            || (rule.attributes_match != MatchType::Empty && rule.attributes.is_empty())
        {
            return true;
        }
        let actual = node.attributes();
        matches_items(
            rule.attributes_match,
            actual.is_empty(),
            rule.attributes.iter().map(|(key, value)| {
                actual.iter().any(|(name, actual_value)| {
                    name.eq_ignore_ascii_case(key) && actual_value.eq_ignore_ascii_case(value)
                })
            }),
        )
    }

    // Use the same filtered children as Accessible.GetChildren. This also follows
    // grafts from other producers already attached to the consumer tree.
    // Objects owned by a different AT-SPI service are outside this tree.
    // Reverse canonical order visits each subtree's children before its root.
    fn visit<'a>(
        &self,
        roots: impl DoubleEndedIterator<Item = NodeRef<'a>>,
        window_focused: bool,
        mut found: impl FnMut(FullNodeId) -> bool,
    ) {
        let mut roots = roots;
        while let Some(root) = if self.reverse {
            roots.next_back()
        } else {
            roots.next()
        } {
            if (!self.reverse || !self.traverse)
                && self.matches(root, window_focused)
                && found(root.id())
            {
                return;
            }
            if !self.traverse {
                continue;
            }
            // Each frame retains the child iterator, so a small limit does not
            // require collecting all siblings or walking the full subtree.
            let mut stack = vec![(root, root.filtered_children(filter))];
            while let Some((parent, children)) = stack.last_mut() {
                let child = if self.reverse {
                    children.next_back()
                } else {
                    children.next()
                };
                if let Some(child) = child {
                    if !self.reverse && self.matches(child, window_focused) && found(child.id()) {
                        return;
                    }
                    stack.push((child, child.filtered_children(filter)));
                } else {
                    if self.reverse && self.matches(*parent, window_focused) && found(parent.id()) {
                        return;
                    }
                    stack.pop();
                }
            }
        }
    }
}

impl PlatformNode {
    pub fn collection_matches(&self, query: &CollectionQuery) -> Result<Vec<FullNodeId>> {
        self.resolve_with_context(|node, tree, _| {
            let mut matches = Vec::new();
            query.visit(
                node.filtered_children(filter),
                tree.state().focus_id().is_some(),
                |id| {
                    matches.push(id);
                    matches.len() == query.limit
                },
            );
            Ok(matches)
        })
    }
}

impl PlatformRoot {
    pub fn collection_matches(&self, query: &CollectionQuery) -> Result<Vec<(usize, FullNodeId)>> {
        // Release the application lock before taking tree locks. Each adapter
        // is visited under its own read lock for a consistent local snapshot.
        let adapters = self.resolve_app_context(|context| Ok(context.adapters.clone()))?;
        let mut matches = Vec::new();
        let mut adapters = adapters.into_iter();
        while let Some((adapter_id, context)) = if query.reverse {
            adapters.next_back()
        } else {
            adapters.next()
        } {
            let tree = context.read_tree();
            let state = tree.state();
            query.visit(
                std::iter::once(state.root()),
                state.focus_id().is_some(),
                |id| {
                    matches.push((adapter_id, id));
                    matches.len() == query.limit
                },
            );
            if matches.len() == query.limit && query.limit != 0 {
                break;
            }
        }
        Ok(matches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Adapter, AdapterCallback, AppContext, Error, Event, WindowBounds};
    use accesskit::{
        ActionHandler, ActionRequest, Node, NodeId, Role, TreeId, TreeInfo, TreeUpdate,
    };
    use atspi_common::{Role as AtspiRole, State};

    struct NoOp;

    impl AdapterCallback for NoOp {
        fn register_interfaces(&self, _: &Adapter, _: FullNodeId, _: InterfaceSet) {}
        fn unregister_interfaces(&self, _: &Adapter, _: FullNodeId, _: InterfaceSet) {}
        fn emit_event(&self, _: &Adapter, _: Event) {}
    }

    impl ActionHandler for NoOp {
        fn do_action(&mut self, _: ActionRequest) {}
    }

    fn node(role: Role, children: &[u64]) -> Node {
        let mut node = Node::new(role);
        node.set_children(children.iter().copied().map(NodeId).collect::<Vec<_>>());
        node
    }

    fn update(tree_id: TreeId, nodes: Vec<(u64, Node)>) -> TreeUpdate {
        TreeUpdate {
            nodes: nodes
                .into_iter()
                .map(|(id, node)| (NodeId(id), node))
                .collect(),
            tree: Some(TreeInfo::new(NodeId(0))),
            tree_id,
            focus: NodeId(0),
        }
    }

    fn adapter(update: TreeUpdate) -> Adapter {
        Adapter::new(
            &AppContext::new(None),
            NoOp,
            update,
            true,
            WindowBounds::default(),
            NoOp,
        )
    }

    fn words(values: &[usize]) -> Vec<i32> {
        let mut words = vec![0; values.iter().max().map_or(0, |value| value / 32 + 1)];
        for value in values {
            words[value / 32] |= 1 << (value % 32);
        }
        words
    }

    #[test]
    fn filters_roles_states_attributes_and_interfaces_with_inversion() {
        let mut first = node(Role::Button, &[]);
        first.add_action(accesskit::Action::Click);
        first.set_html_id("primary");
        let adapter = adapter(update(
            TreeId::ROOT,
            vec![
                (0, node(Role::Window, &[1, 2, 3])),
                (1, first),
                (2, node(Role::Button, &[])),
                (3, node(Role::Heading, &[])),
            ],
        ));
        let root = adapter.platform_node(adapter.root_id());
        let children: Vec<_> = root.map_children(|id| id).unwrap();

        let rule = CollectionMatchRule {
            states: words(&[crate::StateSet::from(State::Visible)
                .bits()
                .trailing_zeros() as usize]),
            states_match: MatchType::All,
            roles: words(&[AtspiRole::Button as usize, AtspiRole::Heading as usize]),
            roles_match: MatchType::Any,
            interfaces: vec!["action".into(), "org.a11y.atspi.Collection".into()],
            interfaces_match: MatchType::All,
            attributes: HashMap::from([("id".into(), "primary".into())]),
            attributes_match: MatchType::All,
            ..Default::default()
        };
        let matches = |rule| {
            root.collection_matches(
                &CollectionQuery::new(rule, SortOrder::Canonical, 0, true).unwrap(),
            )
            .unwrap()
        };
        assert_eq!(matches(rule.clone()), children[..1]);
        assert_eq!(
            matches(CollectionMatchRule {
                invert: true,
                ..rule.clone()
            }),
            children[1..]
        );
        assert!(
            matches(CollectionMatchRule {
                roles_match: MatchType::All,
                ..rule
            })
            .is_empty()
        );
        assert_eq!(
            matches(CollectionMatchRule {
                roles: words(&[AtspiRole::Button as usize]),
                roles_match: MatchType::NA,
                attributes_match: MatchType::Empty,
                ..Default::default()
            }),
            children[2..]
        );
        assert_eq!(
            matches(CollectionMatchRule {
                interfaces: vec!["org.a11y.atspi.Table".into(), "Action".into()],
                interfaces_match: MatchType::Any,
                ..Default::default()
            }),
            children[..1]
        );
        assert_eq!(
            matches(CollectionMatchRule {
                states: words(&[crate::StateSet::from(State::Focused)
                    .bits()
                    .trailing_zeros() as usize]),
                states_match: MatchType::NA,
                ..Default::default()
            }),
            children
        );
    }

    #[test]
    fn supports_signed_words_and_empty_criteria() {
        let word = (1u32 << 31) as i32;
        let actual = |index| if index == 1 { word as u32 } else { 0 };
        assert!(matches_bits(MatchType::All, &[0, word], false, actual));
        assert!(!matches_bits(MatchType::All, &[0, word | 1], false, actual));
        assert!(matches_bits(MatchType::Any, &[0, word | 1], false, actual));
        assert!(!matches_bits(MatchType::NA, &[0, word], false, actual));
        assert!(!matches_bits(MatchType::Any, &[0, 0, word], false, actual));
        assert!(matches_bits(MatchType::Any, &[0, 0], false, actual));
        assert!(!matches_bits(MatchType::Empty, &[0, 0], false, actual));
        assert!(matches_bits(MatchType::Empty, &[0, word], false, actual));
        assert!(matches_bits(MatchType::Empty, &[], true, |_| 0));
    }

    #[test]
    fn searches_filtered_grafted_tree_in_both_orders_and_observes_updates() {
        let subtree = TreeId(accesskit::Uuid::from_u128(1));
        let mut graft = node(Role::GenericContainer, &[]);
        graft.set_tree_id(subtree);
        let mut hidden = node(Role::Group, &[7]);
        hidden.set_hidden();
        let mut adapter = adapter(update(
            TreeId::ROOT,
            vec![
                (0, node(Role::Window, &[1, 2, 3, 4])),
                (1, node(Role::Group, &[5])),
                (2, graft),
                (3, node(Role::GenericContainer, &[6])),
                (4, hidden),
                (5, node(Role::Heading, &[])),
                (6, node(Role::Button, &[])),
                (7, node(Role::Heading, &[])),
            ],
        ));
        let root = adapter.platform_node(adapter.root_id());
        let run = |sort, count, traverse| {
            let query = CollectionQuery::new(CollectionMatchRule::default(), sort, count, traverse)
                .unwrap();
            root.collection_matches(&query).unwrap()
        };
        let before = run(SortOrder::Canonical, 0, false);
        assert_eq!(before.len(), 2);
        assert_eq!(run(SortOrder::Canonical, 0, true).len(), 3);
        adapter.update(update(
            subtree,
            vec![
                (0, node(Role::Document, &[1])),
                (1, node(Role::Heading, &[])),
            ],
        ));
        let direct = run(SortOrder::Canonical, 0, false);
        assert_eq!(direct.len(), 3);
        assert_eq!((direct[0], direct[2]), (before[0], before[1]));
        let local_child = adapter
            .platform_node(direct[0])
            .child_at_index(0)
            .unwrap()
            .unwrap();
        let grafted_child = adapter
            .platform_node(direct[1])
            .child_at_index(0)
            .unwrap()
            .unwrap();
        assert_ne!(local_child, grafted_child);
        let all = [direct[0], local_child, direct[1], grafted_child, direct[2]];
        assert_eq!(run(SortOrder::Canonical, 0, true), all);
        assert_eq!(run(SortOrder::Canonical, 2, true), all[..2]);
        assert_eq!(run(SortOrder::ReverseCanonical, 2, true), [all[4], all[3]]);
        assert_eq!(
            run(SortOrder::ReverseCanonical, 0, true),
            [all[4], all[3], all[2], all[1], all[0]]
        );
        assert_eq!(
            run(SortOrder::ReverseCanonical, 2, false),
            [direct[2], direct[1]]
        );
        adapter.update(TreeUpdate {
            tree: None,
            ..update(TreeId::ROOT, vec![(0, node(Role::Window, &[1, 3, 4]))])
        });
        assert_eq!(run(SortOrder::Canonical, 0, false), before);
        let query = CollectionQuery::new(
            CollectionMatchRule::default(),
            SortOrder::Canonical,
            0,
            true,
        )
        .unwrap();
        assert!(matches!(
            adapter.platform_node(direct[1]).collection_matches(&query),
            Err(Error::Defunct)
        ));
    }

    #[test]
    fn applies_order_and_count_across_adapter_roots() {
        let app = AppContext::new(None);
        let make_adapter = || {
            Adapter::new(
                &app,
                NoOp,
                update(
                    TreeId::ROOT,
                    vec![(0, node(Role::Window, &[1])), (1, node(Role::Heading, &[]))],
                ),
                true,
                WindowBounds::default(),
                NoOp,
            )
        };
        let first = make_adapter();
        let second = make_adapter();
        let root = first.platform_root();
        let run = |sort, count, traverse| {
            root.collection_matches(
                &CollectionQuery::new(CollectionMatchRule::default(), sort, count, traverse)
                    .unwrap(),
            )
            .unwrap()
        };
        let roots: Vec<_> = root.map_child_ids(|id| id).unwrap();
        assert_eq!(run(SortOrder::Canonical, 0, false), roots);
        assert_eq!(
            run(SortOrder::Canonical, 3, true)
                .iter()
                .map(|(adapter, _)| *adapter)
                .collect::<Vec<_>>(),
            [roots[0].0, roots[0].0, roots[1].0]
        );
        assert_eq!(run(SortOrder::ReverseCanonical, 1, true)[0].0, roots[1].0);
        drop(second);
        assert_eq!(run(SortOrder::Canonical, 0, false), roots[..1]);
    }
}
