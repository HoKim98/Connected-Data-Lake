// SPDX-License-Identifier: MIT

use super::*;
use std::collections::BTreeSet;

pub(super) struct Insertion {
    root: u64,
    node: u64,
    cursor: u64,
    parent: u64,
    left: bool,
}

impl ObjectHeap<'_> {
    fn storage(
        &self,
        address: u64,
        size: usize,
    ) -> Result<(*mut u8, u64, &Layout), String> {
        let inside = |base: u64, layout: &Layout| {
            address
                .checked_sub(base)
                .and_then(|offset| offset.checked_add(size as u64))
                .is_some_and(|end| end <= layout.size as u64)
        };
        if let Some((&base, object)) =
            self.allocations.range(..=address).next_back()
            && !object.retired
            && inside(base, &object.layout)
        {
            return Ok((object.pointer.cast(), base, &object.layout));
        }
        if let Some((&base, layout)) =
            self.bindings.range(..=address).next_back()
            && inside(base, layout)
        {
            return Ok((base as *mut u8, base, layout));
        }
        Err("graph storage address".into())
    }

    fn word(&self, address: u64) -> Result<u64, String> {
        let (pointer, base, _) = self.storage(address, 8)?;
        Ok(unsafe {
            pointer
                .add((address - base) as usize)
                .cast::<u64>()
                .read_unaligned()
        })
    }

    fn put(&mut self, address: u64, value: u64) -> Result<(), String> {
        let (pointer, base, _) = self.storage(address, 8)?;
        unsafe {
            pointer
                .add((address - base) as usize)
                .cast::<u64>()
                .write_unaligned(value)
        };
        Ok(())
    }

    pub(super) fn spin(
        &mut self,
        address: u64,
        acquire: bool,
    ) -> Result<u64, String> {
        let (pointer, base, layout) = self.storage(address, 4)?;
        if !layout.fields.iter().any(|field| matches!(*field, Field::Lock(offset) if base + offset as u64 == address)) {
            return Err("graph lock field".into());
        }
        if acquire && self.locked.is_some()
            || !acquire
                && (self.locked != Some(address) || self.insertion.is_some())
        {
            return Err("graph lock ownership".into());
        }
        unsafe {
            pointer
                .add((address - base) as usize)
                .cast::<u32>()
                .write(u32::from(acquire))
        };
        self.locked = acquire.then_some(address);
        Ok(0)
    }

    fn root(
        &self,
        address: u64,
        tree: bool,
        locked: bool,
    ) -> Result<(u64, usize), String> {
        let (_, base, layout) = self.storage(address, 16)?;
        if locked && !layout.fields.iter().any(|field| matches!(*field, Field::Lock(offset) if self.locked == Some(base + offset as u64))) {
            return Err("graph root lock ownership".into());
        }
        layout
            .fields
            .iter()
            .find_map(|field| match *field {
                Field::Root {
                    offset,
                    kind,
                    node_offset,
                    tree: value,
                } if base + offset as u64 == address && value == tree => {
                    Some((kind, node_offset))
                }
                _ => None,
            })
            .ok_or_else(|| "graph root field".into())
    }

    fn node(&self, address: u64, tree: bool) -> Result<(u64, u64), String> {
        let (&base, object) = self
            .allocations
            .range(..=address)
            .next_back()
            .filter(|(_, object)| !object.retired)
            .ok_or("graph node allocation")?;
        if !object.layout.fields.iter().any(|field| match *field {
            Field::TreeNode(offset) => tree && base + offset as u64 == address,
            Field::ListNode(offset) => !tree && base + offset as u64 == address,
            _ => false,
        }) {
            return Err("graph node field".into());
        }
        Ok((base, object.kind))
    }

    fn member(&self, root: u64, node: u64, tree: bool) -> Result<u64, String> {
        let (kind, offset) = self.root(root, tree, false)?;
        let (base, actual) = self.node(node, tree)?;
        if kind != actual || base + offset as u64 != node {
            return Err("graph node target type".into());
        }
        Ok(base)
    }

    fn parent(&self, node: u64) -> Result<u64, String> {
        Ok(self.word(node)? & !3)
    }

    fn red(&self, node: u64) -> Result<bool, String> {
        Ok(node != 0 && self.word(node)? & 1 == 0)
    }

    fn child(&self, node: u64, right: bool) -> Result<u64, String> {
        if node == 0 {
            Ok(0)
        } else {
            self.word(node + if right { 8 } else { 16 })
        }
    }

    fn set_child(
        &mut self,
        node: u64,
        right: bool,
        child: u64,
    ) -> Result<(), String> {
        self.put(node + if right { 8 } else { 16 }, child)
    }

    fn set_parent(&mut self, node: u64, parent: u64) -> Result<(), String> {
        if node != 0 {
            self.put(node, parent | (self.word(node)? & 3))?;
        }
        Ok(())
    }

    fn color(&mut self, node: u64, red: bool) -> Result<(), String> {
        if node != 0 {
            self.put(node, (self.word(node)? & !1) | u64::from(!red))?;
        }
        Ok(())
    }

    fn minimum(&self, mut node: u64) -> Result<u64, String> {
        for _ in 0..=self.allocations.len() {
            let child = self.child(node, false)?;
            if child == 0 {
                return Ok(node);
            }
            node = child;
        }
        Err("graph tree cycle".into())
    }

    fn replace(
        &mut self,
        root: u64,
        node: u64,
        replacement: u64,
    ) -> Result<(), String> {
        let parent = self.parent(node)?;
        if parent == 0 {
            self.put(root, replacement)?;
        } else {
            self.set_child(
                parent,
                self.child(parent, true)? == node,
                replacement,
            )?;
        }
        self.set_parent(replacement, parent)
    }

    fn rotate(
        &mut self,
        root: u64,
        pivot: u64,
        left: bool,
    ) -> Result<(), String> {
        let top = self.child(pivot, left)?;
        if top == 0 {
            return Err("graph rotation child".into());
        }
        let middle = self.child(top, !left)?;
        self.set_child(pivot, left, middle)?;
        self.set_parent(middle, pivot)?;
        self.replace(root, pivot, top)?;
        self.set_child(top, !left, pivot)?;
        self.set_parent(pivot, top)
    }

    fn inserted(&mut self, state: Insertion) -> Result<u64, String> {
        let root = state.root;
        let mut node = state.node;
        self.put(node, state.parent)?;
        self.set_child(node, false, 0)?;
        self.set_child(node, true, 0)?;
        if state.parent == 0 {
            self.put(root, node)?;
        } else {
            self.set_child(state.parent, !state.left, node)?;
        }
        let mut limit = self.allocations.len() + 1;
        while self.parent(node)? != 0 && self.red(self.parent(node)?)? {
            if limit == 0 {
                return Err("graph insertion cycle".into());
            }
            limit -= 1;
            let mut parent = self.parent(node)?;
            let mut grand = self.parent(parent)?;
            let left = self.child(grand, false)? == parent;
            let uncle = self.child(grand, left)?;
            if self.red(uncle)? {
                self.color(parent, false)?;
                self.color(uncle, false)?;
                self.color(grand, true)?;
                node = grand;
            } else {
                if self.child(parent, left)? == node {
                    node = parent;
                    self.rotate(root, node, left)?;
                    parent = self.parent(node)?;
                    grand = self.parent(parent)?;
                }
                self.color(parent, false)?;
                self.color(grand, true)?;
                self.rotate(root, grand, !left)?;
            }
        }
        self.color(self.word(root)?, false)?;
        self.put(root + 8, self.minimum(self.word(root)?)?)?;
        self.put(state.node + 24, root)?;
        Ok(0)
    }

    pub(super) fn tree_begin(
        &mut self,
        root: u64,
        node: u64,
    ) -> Result<u64, String> {
        self.root(root, true, true)?;
        let base = self.member(root, node, true)?;
        if self.insertion.is_some() {
            return Err("graph callback mutation".into());
        }
        if self.word(node + 24)? != 0 {
            self.release(base)?;
            return Ok((-22i64) as u64);
        }
        self.put(node + 24, u64::MAX)?;
        let cursor = self.word(root)?;
        let state = Insertion {
            root,
            node,
            cursor,
            parent: 0,
            left: false,
        };
        if cursor == 0 {
            self.inserted(state)
        } else {
            self.insertion = Some(state);
            Ok(cursor)
        }
    }

    pub(super) fn tree_step(
        &mut self,
        node: u64,
        less: bool,
    ) -> Result<u64, String> {
        let mut state = self
            .insertion
            .take()
            .ok_or("graph insertion continuation")?;
        if state.node != node {
            return Err("graph insertion node identity".into());
        }
        self.root(state.root, true, true)?;
        state.parent = state.cursor;
        state.left = less;
        state.cursor = self.child(state.parent, !less)?;
        if state.cursor == 0 {
            self.inserted(state)
        } else {
            let next = state.cursor;
            self.insertion = Some(state);
            Ok(next)
        }
    }

    fn erase_balance(
        &mut self,
        root: u64,
        mut node: u64,
        mut parent: u64,
    ) -> Result<(), String> {
        let mut limit = self.allocations.len() + 1;
        while node != self.word(root)? && !self.red(node)? {
            if limit == 0 || parent == 0 {
                return Err("graph removal ancestry".into());
            }
            limit -= 1;
            let left = self.child(parent, false)? == node;
            let mut sibling = self.child(parent, left)?;
            if self.red(sibling)? {
                self.color(sibling, false)?;
                self.color(parent, true)?;
                self.rotate(root, parent, left)?;
                sibling = self.child(parent, left)?;
            }
            if !self.red(self.child(sibling, false)?)?
                && !self.red(self.child(sibling, true)?)?
            {
                self.color(sibling, true)?;
                node = parent;
                parent = self.parent(node)?;
            } else {
                if !self.red(self.child(sibling, left)?)? {
                    self.color(self.child(sibling, !left)?, false)?;
                    self.color(sibling, true)?;
                    self.rotate(root, sibling, !left)?;
                    sibling = self.child(parent, left)?;
                }
                self.color(sibling, self.red(parent)?)?;
                self.color(parent, false)?;
                self.color(self.child(sibling, left)?, false)?;
                self.rotate(root, parent, left)?;
                node = self.word(root)?;
                parent = 0;
            }
        }
        self.color(node, false)
    }

    pub(super) fn tree_remove(
        &mut self,
        root: u64,
        node: u64,
    ) -> Result<u64, String> {
        self.root(root, true, true)?;
        self.member(root, node, true)?;
        if self.insertion.is_some() {
            return Err("graph callback mutation".into());
        }
        if self.word(node + 24)? != root {
            return Ok(0);
        }
        self.erase(root, node)?;
        Ok(node)
    }

    fn erase(&mut self, root: u64, node: u64) -> Result<(), String> {
        let left = self.child(node, false)?;
        let right = self.child(node, true)?;
        let mut red = self.red(node)?;
        let (next, parent);
        if left == 0 {
            next = right;
            parent = self.parent(node)?;
            self.replace(root, node, right)?;
        } else if right == 0 {
            next = left;
            parent = self.parent(node)?;
            self.replace(root, node, left)?;
        } else {
            let successor = self.minimum(right)?;
            red = self.red(successor)?;
            next = self.child(successor, true)?;
            if self.parent(successor)? == node {
                parent = successor;
                self.set_parent(next, successor)?;
            } else {
                parent = self.parent(successor)?;
                self.replace(root, successor, next)?;
                self.set_child(successor, true, right)?;
                self.set_parent(right, successor)?;
            }
            self.replace(root, node, successor)?;
            self.set_child(successor, false, left)?;
            self.set_parent(left, successor)?;
            self.color(successor, self.red(node)?)?;
        }
        if !red {
            self.erase_balance(root, next, parent)?;
        }
        self.put(node, node)?;
        self.put(node + 24, 0)?;
        self.put(root + 8, self.minimum(self.word(root)?)?)
    }

    pub(super) fn tree_read(
        &self,
        root: u64,
        node: u64,
        ordinal: u32,
    ) -> Result<u64, String> {
        self.root(root, true, true)?;
        match ordinal {
            TREE_ROOT => self.word(root),
            TREE_FIRST => self.word(root + 8),
            TREE_LEFT | TREE_RIGHT => {
                self.member(root, node, true)?;
                if self.word(node + 24)? != root {
                    Ok(0)
                } else {
                    self.child(node, ordinal == TREE_RIGHT)
                }
            }
            _ => Err("tree read operation".into()),
        }
    }

    pub(super) fn list_push(
        &mut self,
        root: u64,
        node: u64,
        back: bool,
    ) -> Result<u64, String> {
        self.root(root, false, true)?;
        let base = self.member(root, node, false)?;
        if self.insertion.is_some() {
            return Err("graph callback mutation".into());
        }
        if self.word(node + 16)? != 0 {
            self.release(base)?;
            return Ok((-22i32) as u32 as u64);
        }
        if self.word(root)? == 0 {
            self.put(root, root)?;
            self.put(root + 8, root)?;
        }
        let previous = if back { self.word(root + 8)? } else { root };
        let next = if back { root } else { self.word(root)? };
        self.put(node, next)?;
        self.put(node + 8, previous)?;
        self.put(previous, node)?;
        self.put(next + 8, node)?;
        self.put(node + 16, root)?;
        Ok(0)
    }

    pub(super) fn list_read(
        &mut self,
        root: u64,
        back: bool,
        pop: bool,
    ) -> Result<u64, String> {
        self.root(root, false, true)?;
        if pop && self.insertion.is_some() {
            return Err("graph callback mutation".into());
        }
        if self.word(root)? == 0 {
            if pop {
                self.put(root, root)?;
                self.put(root + 8, root)?;
            }
            return Ok(0);
        }
        let node = self.word(root + if back { 8 } else { 0 })?;
        if node == root {
            return Ok(0);
        }
        self.member(root, node, false)?;
        if self.word(node + 16)? != root {
            return Err("list node owner".into());
        }
        if pop {
            let next = self.word(node)?;
            let previous = self.word(node + 8)?;
            self.put(previous, next)?;
            self.put(next + 8, previous)?;
            self.put(node, node)?;
            self.put(node + 8, node)?;
            self.put(node + 16, 0)?;
        }
        Ok(node)
    }

    pub(super) fn drain_graph(
        &mut self,
        root: u64,
        tree: bool,
    ) -> Result<Vec<u64>, String> {
        self.root(root, tree, false)?;
        let mut nodes = Vec::new();
        let mut seen = BTreeSet::new();
        let mut pending = vec![self.word(root)?];
        while let Some(node) = pending.pop() {
            if node == 0 || !tree && node == root {
                continue;
            }
            if !seen.insert(node) {
                return Err("graph destruction cycle".into());
            }
            nodes.push(self.member(root, node, tree)?);
            if self.word(node + if tree { 24 } else { 16 })? != root {
                return Err("graph destruction owner".into());
            }
            if tree {
                pending.push(self.child(node, false)?);
                pending.push(self.child(node, true)?);
            } else {
                pending.push(self.word(node)?);
            }
            self.put(node, node)?;
            self.put(node + if tree { 24 } else { 16 }, 0)?;
            if !tree {
                self.put(node + 8, node)?;
            }
        }
        self.put(root, if tree { 0 } else { root })?;
        self.put(root + 8, if tree { 0 } else { root })?;
        Ok(nodes)
    }

    pub fn restore_tree(
        &mut self,
        root: u64,
        top: u64,
        nodes: &[(u64, u64, u64, bool)],
    ) -> Result<(), String> {
        let (_, offset) = self.root(root, true, false)?;
        for object in core::iter::once(top)
            .chain(nodes.iter().flat_map(|row| [row.0, row.1, row.2]))
        {
            if object.checked_add(offset as u64).is_none() {
                return Err("tree import node extent".into());
            }
        }
        let node = |object| {
            if object == 0 {
                0
            } else {
                object + offset as u64
            }
        };
        let mut parents = BTreeMap::new();
        let addresses = nodes.iter().map(|row| row.0).collect::<BTreeSet<_>>();
        if addresses.len() != nodes.len()
            || top != 0 && !addresses.contains(&top)
            || top == 0 && !nodes.is_empty()
        {
            return Err("tree import identity".into());
        }
        for &(object, left, right, _) in nodes {
            self.member(root, node(object), true)?;
            for child in [left, right] {
                if child != 0
                    && (!addresses.contains(&child)
                        || parents.insert(child, object).is_some())
                {
                    return Err("tree import child identity".into());
                }
            }
        }
        if parents.contains_key(&top)
            || parents.len() != nodes.len().saturating_sub(1)
        {
            return Err("tree import ancestry".into());
        }
        let mut seen = BTreeSet::new();
        let mut pending = vec![top];
        let links = nodes
            .iter()
            .map(|row| (row.0, *row))
            .collect::<BTreeMap<_, _>>();
        while let Some(object) = pending.pop() {
            if object == 0 {
                continue;
            }
            if !seen.insert(object) {
                return Err("tree import cycle".into());
            }
            let row = links[&object];
            pending.push(row.1);
            pending.push(row.2);
        }
        if seen != addresses {
            return Err("tree import connectivity".into());
        }
        for &(object, left, right, red) in nodes {
            self.put(
                node(object),
                node(parents.get(&object).copied().unwrap_or(0))
                    | u64::from(!red),
            )?;
            self.set_child(node(object), false, node(left))?;
            self.set_child(node(object), true, node(right))?;
            self.put(node(object) + 24, root)?;
        }
        self.put(root, node(top))?;
        self.put(root + 8, self.minimum(node(top))?)
    }

    pub fn restore_list(
        &mut self,
        root: u64,
        objects: &[u64],
    ) -> Result<(), String> {
        let (_, offset) = self.root(root, false, false)?;
        let mut previous = root;
        let mut seen = BTreeSet::new();
        self.put(root, root)?;
        self.put(root + 8, root)?;
        for &object in objects {
            let node = object
                .checked_add(offset as u64)
                .ok_or("list import node extent")?;
            self.member(root, node, false)?;
            if !seen.insert(node) {
                return Err("list import identity".into());
            }
            self.put(previous, node)?;
            self.put(node + 8, previous)?;
            self.put(node, root)?;
            self.put(node + 16, root)?;
            previous = node;
        }
        self.put(root + 8, previous)
    }
}
