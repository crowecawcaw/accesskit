// Copyright 2026 The AccessKit Authors. All rights reserved.
// Licensed under the Apache License, Version 2.0 (found in
// the LICENSE-APACHE file) or the MIT license (found in
// the LICENSE-MIT file), at your option.

use std::collections::HashMap;

use accesskit_consumer::{FilterResult, FullNodeId, NodeRef, common_filter_with_parent_result};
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

enum InterfaceCriterion {
    Interface(Interface),
    Action(String),
    Unknown,
}

impl InterfaceCriterion {
    fn parse(name: &str) -> Self {
        let name = name.strip_prefix("org.a11y.atspi.").unwrap_or(name);
        if let Some((kind, action)) = name.split_once('(') {
            if kind.eq_ignore_ascii_case("Action") {
                if let Some(action) = action.strip_suffix(')') {
                    return Self::Action(action.to_owned());
                }
            }
            return Self::Unknown;
        }
        interface_from_name(name).map_or(Self::Unknown, Self::Interface)
    }

    fn matches(&self, node: &NodeWrapper<'_>, actual: InterfaceSet) -> bool {
        match self {
            Self::Interface(interface) => actual.contains(*interface),
            Self::Action(name) => node
                .default_action_name()
                .is_some_and(|actual| actual.eq_ignore_ascii_case(name)),
            Self::Unknown => false,
        }
    }
}

// The ATK bridge and Orca use colons to encode multiple criteria for the
// same attribute name. Backslash quotes the following character.
fn attribute_values(value: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut current = String::new();
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        match ch {
            ':' => values.push(std::mem::take(&mut current)),
            '\\' => current.push(chars.next().unwrap_or(ch)),
            _ => current.push(ch),
        }
    }
    values.push(current);
    values
}

fn interface_from_name(name: &str) -> Option<Interface> {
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
    interfaces: Vec<InterfaceCriterion>,
    attributes: Vec<(String, String)>,
    reverse: bool,
    limit: usize,
    traverse: bool,
}

impl CollectionQuery {
    pub fn new(
        mut rule: CollectionMatchRule,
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
            .map(|name| InterfaceCriterion::parse(name))
            .collect();
        let attributes = std::mem::take(&mut rule.attributes)
            .into_iter()
            .flat_map(|(name, values)| {
                attribute_values(&values)
                    .into_iter()
                    .map(move |value| (name.clone(), value))
            })
            .collect();
        for words in [&mut rule.roles, &mut rule.states] {
            words.truncate(
                words
                    .iter()
                    .rposition(|word| *word != 0)
                    .map_or(0, |index| index + 1),
            );
        }
        Ok(Self {
            rule,
            attributes,
            interfaces,
            reverse,
            limit,
            traverse,
        })
    }

    fn matches(&self, node: NodeRef<'_>, window_focused: bool) -> bool {
        let node = NodeWrapper(&node);
        let rule = &self.rule;
        let roles_match = if rule.roles.is_empty() {
            rule.roles_match != MatchType::Empty
        } else {
            let role = node.role() as usize;
            matches_bits(rule.roles_match, &rule.roles, false, |index| {
                if index == role / 32 {
                    1 << (role % 32)
                } else {
                    0
                }
            })
        };
        (roles_match
            && self.states_match(&node, window_focused)
            && self.interfaces_match(&node)
            && self.attributes_match(&node))
            ^ rule.invert
    }

    fn states_match(&self, node: &NodeWrapper<'_>, window_focused: bool) -> bool {
        let rule = &self.rule;
        if rule.states_match == MatchType::Invalid
            || (rule.states_match != MatchType::Empty && rule.states.is_empty())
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
            return !matches!(mode, MatchType::Any | MatchType::Empty);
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
                .map(|iface| iface.matches(node, actual)),
        )
    }

    fn attributes_match(&self, node: &NodeWrapper<'_>) -> bool {
        let rule = &self.rule;
        if rule.attributes_match == MatchType::Invalid
            || (rule.attributes_match != MatchType::Empty && self.attributes.is_empty())
        {
            return true;
        }
        let actual = node.attributes();
        matches_items(
            rule.attributes_match,
            actual.is_empty(),
            self.attributes.iter().map(|(key, value)| {
                actual.iter().any(|(name, actual_value)| {
                    name.eq_ignore_ascii_case(key) && actual_value.eq_ignore_ascii_case(value)
                })
            }),
        )
    }

    // Reuse the Accessible.GetChildren filter, carrying its result down the
    // tree. Grafts participate through NodeRef::children. Objects owned by
    // a different AT-SPI service are outside this tree.
    fn visit(
        &self,
        root: NodeRef<'_>,
        include_root: bool,
        window_focused: bool,
        mut found: impl FnMut(FullNodeId) -> bool,
    ) {
        let mut emit = |node: NodeRef<'_>| self.matches(node, window_focused) && found(node.id());
        let defer = self.reverse && self.traverse;
        if include_root && !defer && (emit(root) || !self.traverse) {
            return;
        }

        // Each frame retains the child iterator so a limited query need only
        // visit the part of the tree required by its sort order.
        let mut stack = vec![(
            root.children(),
            filter(&root),
            (include_root && defer).then_some(root),
        )];
        while let Some((children, parent_result, deferred)) = stack.last_mut() {
            let child = if self.reverse {
                children.next_back()
            } else {
                children.next()
            };
            let Some(child) = child else {
                // Reverse canonical order visits children before their parent.
                if deferred.take().is_some_and(&mut emit) {
                    return;
                }
                stack.pop();
                continue;
            };
            let result = common_filter_with_parent_result(&child, *parent_result);
            match result {
                FilterResult::ExcludeSubtree => {}
                // Transparent nodes contribute children at the current exposed depth.
                FilterResult::ExcludeNode => stack.push((child.children(), result, None)),
                FilterResult::Include => {
                    if !defer && emit(child) {
                        return;
                    }
                    if self.traverse {
                        stack.push((child.children(), result, defer.then_some(child)));
                    }
                }
            }
        }
    }
}

impl PlatformNode {
    pub(crate) fn reverse_collection_descendants(&self) -> Result<Vec<FullNodeId>> {
        let query = CollectionQuery {
            rule: CollectionMatchRule::default(),
            interfaces: Vec::new(),
            attributes: Vec::new(),
            reverse: true,
            limit: 0,
            traverse: true,
        };
        self.collection_matches(&query)
    }

    pub fn collection_matches(&self, query: &CollectionQuery) -> Result<Vec<FullNodeId>> {
        self.collection_matches_where(query, |_| true)
    }

    /// Return matching descendants accepted by `is_available`, up to the query limit.
    pub fn collection_matches_where(
        &self,
        query: &CollectionQuery,
        is_available: impl Fn(FullNodeId) -> bool,
    ) -> Result<Vec<FullNodeId>> {
        self.resolve_with_context(|node, tree, _| {
            let mut matches = Vec::new();
            query.visit(node, false, tree.state().focus_id().is_some(), |id| {
                if !is_available(id) {
                    return false;
                }
                matches.push(id);
                matches.len() == query.limit
            });
            Ok(matches)
        })
    }
}

impl PlatformRoot {
    pub fn collection_matches(&self, query: &CollectionQuery) -> Result<Vec<(usize, FullNodeId)>> {
        self.collection_matches_where(query, |_, _| true)
    }

    /// Return matching descendants accepted by `is_available`, up to the query limit.
    pub fn collection_matches_where(
        &self,
        query: &CollectionQuery,
        is_available: impl Fn(usize, FullNodeId) -> bool,
    ) -> Result<Vec<(usize, FullNodeId)>> {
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
            query.visit(state.root(), true, state.focus_id().is_some(), |id| {
                if !is_available(adapter_id, id) {
                    return false;
                }
                matches.push((adapter_id, id));
                matches.len() == query.limit
            });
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
    fn match_modes_use_exposed_properties_and_handle_empty_criteria() {
        let mut button = node(Role::Button, &[]);
        button.add_action(accesskit::Action::Click);
        button.set_html_id("A:B");
        button.set_braille_label("Primary");
        let mut checkbox = node(Role::CheckBox, &[]);
        checkbox.set_toggled(accesskit::Toggled::False);
        checkbox.set_html_id("other");
        // Role descriptions cause AT-SPI to expose Extended instead of Button.
        let mut heading = node(Role::Heading, &[]);
        heading.set_level(1);
        let mut described_button = node(Role::Button, &[]);
        described_button.set_role_description("custom");
        let adapter = adapter(update(
            TreeId::ROOT,
            vec![
                (0, node(Role::Window, &[1, 2, 3, 4])),
                (1, button),
                (2, checkbox),
                (3, heading),
                (4, described_button),
            ],
        ));
        let root = adapter.platform_node(adapter.root_id());
        let ids: Vec<_> = root.map_children(|id| id).unwrap();
        assert_eq!(
            adapter
                .platform_node(ids[2])
                .attributes()
                .unwrap()
                .get("level")
                .map(String::as_str),
            Some("2"),
        );
        let checkable = crate::StateSet::from(State::Checkable).bits();
        assert!(checkable >> 32 != 0);
        let visible = crate::StateSet::from(State::Visible).bits();
        let state_mask = checkable | visible;
        let role_mask = words(&[AtspiRole::Button as usize, AtspiRole::Heading as usize]);
        assert!(role_mask.len() > 2);

        let cases = [
            // For each mode: states, roles, attributes, and interfaces.
            (MatchType::All, &[1][..], &[][..], &[0][..], &[0][..]),
            (
                MatchType::Any,
                &[0, 1, 2, 3][..],
                &[0, 2][..],
                &[0][..],
                &[0, 1, 2, 3][..],
            ),
            (MatchType::NA, &[][..], &[1, 3][..], &[1, 2, 3][..], &[][..]),
            (MatchType::Empty, &[1][..], &[][..], &[0][..], &[0][..]),
            (
                MatchType::Invalid,
                &[0, 1, 2, 3][..],
                &[0, 1, 2, 3][..],
                &[0, 1, 2, 3][..],
                &[0, 1, 2, 3][..],
            ),
        ];
        let run = |rule| {
            let query = CollectionQuery::new(rule, SortOrder::Canonical, 20, true).unwrap();
            root.collection_matches(&query).unwrap()
        };
        for (mode, states, roles, attributes, interfaces) in cases {
            let criteria = [
                (
                    CollectionMatchRule {
                        states: vec![state_mask as i32, (state_mask >> 32) as i32],
                        states_match: mode,
                        ..Default::default()
                    },
                    states,
                ),
                (
                    CollectionMatchRule {
                        roles: role_mask.clone(),
                        roles_match: mode,
                        ..Default::default()
                    },
                    roles,
                ),
                (
                    CollectionMatchRule {
                        attributes: HashMap::from([
                            ("ID".into(), r"a\:b".into()),
                            ("braillelabel".into(), "PRIMARY".into()),
                        ]),
                        attributes_match: mode,
                        ..Default::default()
                    },
                    attributes,
                ),
                (
                    CollectionMatchRule {
                        interfaces: vec![
                            "org.a11y.atspi.Accessible".into(),
                            "ACTION(CLICK)".into(),
                        ],
                        interfaces_match: mode,
                        ..Default::default()
                    },
                    interfaces,
                ),
            ];
            for (rule, expected) in criteria {
                let ids: Vec<_> = expected.iter().map(|index| ids[*index]).collect();
                assert_eq!(run(rule.clone()), ids, "{rule:?}");
            }

            for (rule, expected) in [
                (
                    CollectionMatchRule {
                        states_match: mode,
                        ..Default::default()
                    },
                    if mode == MatchType::Empty {
                        &[][..]
                    } else {
                        &ids[..]
                    },
                ),
                (
                    CollectionMatchRule {
                        roles_match: mode,
                        ..Default::default()
                    },
                    if mode == MatchType::Empty {
                        &[][..]
                    } else {
                        &ids[..]
                    },
                ),
                (
                    CollectionMatchRule {
                        attributes_match: mode,
                        ..Default::default()
                    },
                    if mode == MatchType::Empty {
                        &ids[3..]
                    } else {
                        &ids[..]
                    },
                ),
                (
                    CollectionMatchRule {
                        interfaces_match: mode,
                        ..Default::default()
                    },
                    if matches!(mode, MatchType::Empty | MatchType::Any) {
                        &[][..]
                    } else {
                        &ids[..]
                    },
                ),
            ] {
                assert_eq!(run(rule.clone()), expected, "{rule:?}");
            }
        }
        assert_eq!(
            run(CollectionMatchRule {
                attributes: HashMap::from([("id".into(), r"absent:a\:b".into())]),
                attributes_match: MatchType::Any,
                ..Default::default()
            }),
            ids[..1]
        );
        assert_eq!(
            run(CollectionMatchRule {
                roles: words(&[AtspiRole::Heading as usize]),
                roles_match: MatchType::All,
                attributes: HashMap::from([("level".into(), "2".into())]),
                attributes_match: MatchType::All,
                ..Default::default()
            }),
            ids[2..3],
        );
        assert!(
            run(CollectionMatchRule {
                interfaces: vec!["Action(press)".into()],
                interfaces_match: MatchType::All,
                ..Default::default()
            })
            .is_empty()
        );
        assert!(
            run(CollectionMatchRule {
                invert: true,
                ..Default::default()
            })
            .is_empty()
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
    fn reparenting_preserves_identity_through_nested_grafts() {
        let outer_id = TreeId(accesskit::Uuid::from_u128(1));
        let inner_id = TreeId(accesskit::Uuid::from_u128(2));
        let mut outer_graft = node(Role::GenericContainer, &[]);
        outer_graft.set_tree_id(outer_id);
        let mut inner_graft = node(Role::GenericContainer, &[]);
        inner_graft.set_tree_id(inner_id);
        let mut adapter = adapter(update(
            TreeId::ROOT,
            vec![
                (0, node(Role::Window, &[1, 2])),
                (1, node(Role::Group, &[3])),
                (2, node(Role::Group, &[])),
                (3, outer_graft),
            ],
        ));
        adapter.update(update(
            outer_id,
            vec![(0, node(Role::Document, &[1])), (1, inner_graft)],
        ));
        adapter.update(update(inner_id, vec![(0, node(Role::Heading, &[]))]));

        let root = adapter.platform_node(adapter.root_id());
        let left = root.child_at_index(0).unwrap().unwrap();
        let right = root.child_at_index(1).unwrap().unwrap();
        let document = adapter
            .platform_node(left)
            .child_at_index(0)
            .unwrap()
            .unwrap();
        let heading = adapter
            .platform_node(document)
            .child_at_index(0)
            .unwrap()
            .unwrap();
        let query = CollectionQuery::new(
            CollectionMatchRule::default(),
            SortOrder::Canonical,
            0,
            true,
        )
        .unwrap();
        assert_eq!(
            root.collection_matches(&query).unwrap(),
            [left, document, heading, right]
        );
        assert_eq!(
            adapter
                .platform_node(left)
                .collection_matches(&query)
                .unwrap(),
            [document, heading]
        );
        assert!(
            adapter
                .platform_node(heading)
                .collection_matches(&query)
                .unwrap()
                .is_empty()
        );

        adapter.update(TreeUpdate {
            tree: None,
            ..update(
                TreeId::ROOT,
                vec![(1, node(Role::Group, &[])), (2, node(Role::Group, &[3]))],
            )
        });
        assert_eq!(
            root.collection_matches(&query).unwrap(),
            [left, right, document, heading]
        );
        assert!(
            adapter
                .platform_node(left)
                .collection_matches(&query)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            adapter
                .platform_node(right)
                .collection_matches(&query)
                .unwrap(),
            [document, heading]
        );
    }

    #[test]
    fn concurrent_queries_observe_complete_adapter_updates() {
        let mut adapter = adapter(update(
            TreeId::ROOT,
            vec![(0, node(Role::Window, &[1])), (1, node(Role::Button, &[]))],
        ));
        let root = adapter.platform_root();
        let window = adapter.platform_node(adapter.root_id());
        let first = window.child_at_index(0).unwrap().unwrap();
        let query = CollectionQuery::new(
            CollectionMatchRule::default(),
            SortOrder::Canonical,
            0,
            true,
        )
        .unwrap();
        let window_ref = (adapter.id(), adapter.root_id());
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                for i in 0..256 {
                    let children: &[u64] = if i % 2 == 0 { &[1, 2] } else { &[1] };
                    let mut changes = vec![(0, node(Role::Window, children))];
                    if children.len() == 2 {
                        changes.push((2, node(Role::Heading, &[])));
                    }
                    adapter.update(TreeUpdate {
                        tree: None,
                        ..update(TreeId::ROOT, changes)
                    });
                }
            });
            start.wait();
            for _ in 0..256 {
                let matches = root.collection_matches(&query).unwrap();
                assert!(matches.len() == 2 || matches.len() == 3);
                assert_eq!(matches[..2], [window_ref, (window_ref.0, first)]);
                if let Some(extra) = matches.get(2) {
                    assert_eq!(extra.0, window_ref.0);
                    assert_ne!(extra.1, first);
                }
            }
        });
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
