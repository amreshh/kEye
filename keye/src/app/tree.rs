//! The process list as a tree.

use std::cmp::Ordering;

use crate::state::Proc;

/// The process list as a tree: indices in depth-first order, siblings by
/// `cmp`, and each row's `├─ ` prefix. A process stays if `keep` says so
/// or a descendant stays; one whose parent is not listed is a root.
pub(super) fn tree_view(
    list: &[Proc],
    keep: impl Fn(&Proc) -> bool,
    cmp: impl Fn(&Proc, &Proc) -> Ordering,
) -> (Vec<usize>, Vec<String>) {
    use std::collections::HashMap;
    let by_pid: HashMap<u32, usize> = list.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
    let mut children: HashMap<Option<usize>, Vec<usize>> = HashMap::new();
    for (i, p) in list.iter().enumerate() {
        let parent = by_pid.get(&p.ppid).copied().filter(|&j| j != i);
        children.entry(parent).or_default().push(i);
    }
    for kids in children.values_mut() {
        kids.sort_by(|&a, &b| cmp(&list[a], &list[b]));
    }
    // Which processes stay: those kept, and the ancestors of those.
    let mut stays = vec![false; list.len()];
    for (i, p) in list.iter().enumerate() {
        if keep(p) {
            let mut j = Some(i);
            let mut guard = 0;
            while let Some(k) = j {
                if stays[k] || guard > list.len() {
                    break;
                }
                stays[k] = true;
                j = by_pid.get(&list[k].ppid).copied().filter(|&x| x != k);
                guard += 1;
            }
        }
    }
    let (mut view, mut prefix) = (Vec::new(), Vec::new());
    // (index, the prefix its children continue, its own prefix)
    let mut stack: Vec<(usize, String, String)> = Vec::new();
    let push_kids = |stack: &mut Vec<(usize, String, String)>, parent: Option<usize>, cont: &str, depth: usize| {
        let kids: Vec<usize> =
            children.get(&parent).map(|k| k.iter().copied().filter(|&c| stays[c]).collect()).unwrap_or_default();
        for (n, &c) in kids.iter().enumerate().rev() {
            let last = n + 1 == kids.len();
            let (own, next) = if depth == 0 {
                (String::new(), String::new())
            } else if last {
                (format!("{cont}└─ "), format!("{cont}   "))
            } else {
                (format!("{cont}├─ "), format!("{cont}│  "))
            };
            stack.push((c, next, own));
        }
    };
    push_kids(&mut stack, None, "", 0);
    let mut seen = vec![false; list.len()];
    while let Some((i, cont, own)) = stack.pop() {
        if std::mem::replace(&mut seen[i], true) {
            continue;
        }
        view.push(i);
        prefix.push(own);
        let depth = prefix.last().map_or(0, |p| p.chars().count() / 3) + 1;
        push_kids(&mut stack, Some(i), &cont, depth);
    }
    (view, prefix)
}
