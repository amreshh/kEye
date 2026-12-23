//! A small reader for the kernel's BTF (`/sys/kernel/btf/vmlinux`): just
//! enough to find struct member offsets and functions.
//!
//! Rust eBPF programs cannot carry CO-RE relocations, so kEye resolves the
//! few `task_struct`, `mm_struct` and block-layer offsets it needs here and
//! hands them to the programs as globals. The format is described in the
//! kernel's Documentation/bpf/btf.rst.

const MAGIC: u16 = 0xeb9f;

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FWD: u32 = 7;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_FLOAT: u32 = 16;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

#[derive(Clone, Copy)]
struct Type {
    /// Offset of the type record in `data`.
    at: usize,
    name_off: u32,
    kind: u32,
    vlen: u32,
    kflag: bool,
    /// `size` or `type`, depending on the kind.
    size_or_type: u32,
}

/// The parsed blob. Only the offset of each type record is kept, and names
/// are looked up by scanning, so a parse costs the blob plus 4 bytes a type
/// (vmlinux has well over 100k types, and kEye asks for a dozen).
pub struct Btf {
    data: Vec<u8>,
    strings: usize,
    strings_len: usize,
    /// Offset of each type record in `data`, by type id; id 0 is `void`.
    types: Vec<u32>,
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

impl Btf {
    pub fn load() -> Result<Self, String> {
        let data = std::fs::read("/sys/kernel/btf/vmlinux").map_err(|e| format!("/sys/kernel/btf/vmlinux: {e}"))?;
        Self::parse(data)
    }

    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        let bad = || "not a little-endian BTF blob".to_string();
        if u16_at(&data, 0) != Some(MAGIC) {
            return Err(bad());
        }
        let hdr_len = u32_at(&data, 4).ok_or_else(bad)? as usize;
        let type_off = u32_at(&data, 8).ok_or_else(bad)? as usize;
        let type_len = u32_at(&data, 12).ok_or_else(bad)? as usize;
        let str_off = u32_at(&data, 16).ok_or_else(bad)? as usize;
        let str_len = u32_at(&data, 20).ok_or_else(bad)? as usize;
        let (t0, s0) = (hdr_len + type_off, hdr_len + str_off);
        if t0 + type_len > data.len() || s0 + str_len > data.len() || data.len() > u32::MAX as usize {
            return Err("BTF sections run past the end of the data".into());
        }
        let mut types = vec![0];
        let mut at = t0;
        while at < t0 + type_len {
            let info = u32_at(&data, at + 4).ok_or_else(bad)?;
            let vlen = (info & 0xffff) as usize;
            let extra = match (info >> 24) & 0x1f {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
                KIND_ARRAY => 12,
                KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => 12 * vlen,
                KIND_ENUM | KIND_FUNC_PROTO => 8 * vlen,
                KIND_PTR | KIND_FWD | KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_FUNC
                | KIND_FLOAT | KIND_TYPE_TAG => 0,
                k => return Err(format!("unknown BTF kind {k}")),
            };
            types.push(at as u32);
            at += 12 + extra;
        }
        if at != t0 + type_len {
            return Err(bad());
        }
        Ok(Btf { data, strings: s0, strings_len: str_len, types })
    }

    fn ty(&self, id: u32) -> Option<Type> {
        let at = *self.types.get(id as usize).filter(|_| id > 0)? as usize;
        let info = u32_at(&self.data, at + 4)?;
        Some(Type {
            at,
            name_off: u32_at(&self.data, at)?,
            kind: (info >> 24) & 0x1f,
            vlen: info & 0xffff,
            kflag: info >> 31 == 1,
            size_or_type: u32_at(&self.data, at + 8)?,
        })
    }

    fn name(&self, off: u32) -> &str {
        let start = self.strings + off as usize;
        let end = self.strings + self.strings_len;
        let Some(bytes) = self.data.get(start..end) else { return "" };
        let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        std::str::from_utf8(&bytes[..len]).unwrap_or("")
    }

    /// The first type of `kind` named `prefix` + `name`. A struct must be
    /// complete: forward declarations have no members.
    fn find(&self, kind: u32, prefix: &str, name: &str) -> Option<Type> {
        (1..self.types.len() as u32).filter_map(|id| self.ty(id)).find(|t| {
            t.kind == kind
                && (kind != KIND_STRUCT || t.vlen > 0)
                && self.name(t.name_off).strip_prefix(prefix).is_some_and(|n| n == name)
        })
    }

    /// Follows typedefs and qualifiers to the underlying type.
    fn resolve(&self, mut id: u32) -> Option<Type> {
        for _ in 0..32 {
            let t = self.ty(id)?;
            match t.kind {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => id = t.size_or_type,
                _ => return Some(t),
            }
        }
        None
    }

    /// Byte offset of `member` in a struct or union, looking inside
    /// anonymous structs and unions.
    fn member_in(&self, t: Type, member: &str, depth: u32) -> Option<u32> {
        if !matches!(t.kind, KIND_STRUCT | KIND_UNION) || depth > 8 {
            return None;
        }
        for i in 0..t.vlen as usize {
            let at = t.at + 12 + i * 12;
            let name_off = u32_at(&self.data, at)?;
            let type_id = u32_at(&self.data, at + 4)?;
            let raw = u32_at(&self.data, at + 8)?;
            let bits = if t.kflag { raw & 0x00ff_ffff } else { raw };
            if name_off == 0 {
                if let Some(inner) = self.resolve(type_id).and_then(|it| self.member_in(it, member, depth + 1)) {
                    return Some(bits / 8 + inner);
                }
            } else if self.name(name_off) == member {
                // A bitfield shares its bytes with its neighbours: reading
                // it whole would mix them in. (Bitfield size, top 8 bits.)
                let bitfield = t.kflag && raw >> 24 != 0;
                return (bits % 8 == 0 && !bitfield).then_some(bits / 8);
            }
        }
        None
    }

    /// The type of `member` in a struct or union (through anonymous
    /// members), with typedefs resolved.
    fn member_type(&self, t: Type, member: &str, depth: u32) -> Option<Type> {
        if !matches!(t.kind, KIND_STRUCT | KIND_UNION) || depth > 8 {
            return None;
        }
        for i in 0..t.vlen as usize {
            let at = t.at + 12 + i * 12;
            let name_off = u32_at(&self.data, at)?;
            let type_id = u32_at(&self.data, at + 4)?;
            if name_off == 0 {
                if let Some(found) = self.resolve(type_id).and_then(|it| self.member_type(it, member, depth + 1)) {
                    return Some(found);
                }
            } else if self.name(name_off) == member {
                return self.resolve(type_id);
            }
        }
        None
    }

    /// Byte offset of `member` in `struct name`. A dotted path such as
    /// `f_path.dentry` goes through embedded structs.
    pub fn member_offset(&self, name: &str, member: &str) -> Option<u32> {
        let mut t = self.find(KIND_STRUCT, "", name)?;
        let mut total = 0;
        let mut parts = member.split('.').peekable();
        while let Some(part) = parts.next() {
            total += self.member_in(t, part, 0)?;
            if parts.peek().is_some() {
                t = self.member_type(t, part, 0)?;
            }
        }
        Some(total)
    }

    /// Whether the kernel has a function of this name (fentry/fexit target).
    pub fn has_func(&self, name: &str) -> bool {
        self.find(KIND_FUNC, "", name).is_some()
    }

    /// Which argument of `func`, from 0, is called `param`.
    pub fn param_index(&self, func: &str, param: &str) -> Option<u32> {
        let proto = self.ty(self.find(KIND_FUNC, "", func)?.size_or_type).filter(|t| t.kind == KIND_FUNC_PROTO)?;
        (0..proto.vlen)
            .find(|&i| u32_at(&self.data, proto.at + 12 + i as usize * 8).is_some_and(|n| self.name(n) == param))
    }

    /// Whether `tp_btf` programs can attach to this tracepoint: the kernel
    /// describes each one with a `btf_trace_<name>` typedef.
    pub fn has_tracepoint(&self, name: &str) -> bool {
        self.find(KIND_TYPEDEF, "btf_trace_", name).is_some()
    }

    /// Size of `struct name` in bytes.
    #[cfg(test)]
    pub fn struct_size(&self, name: &str) -> Option<u32> {
        Some(self.find(KIND_STRUCT, "", name)?.size_or_type)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny BTF blob: `struct outer { int a; union { int b; struct { int c; }; }; }`.
    fn sample() -> Vec<u8> {
        let strings = b"\0int\0outer\0a\0b\0c\0".to_vec();
        let s = |name: &str| -> u32 {
            let needle = format!("\0{name}\0");
            strings.windows(needle.len()).position(|w| w == needle.as_bytes()).unwrap() as u32 + 1
        };
        let mut types = Vec::new();
        let mut push = |words: &[u32]| {
            for w in words {
                types.extend_from_slice(&w.to_le_bytes());
            }
        };
        // 1: int (4 bytes)
        push(&[s("int"), KIND_INT << 24, 4, 32]);
        // 2: anonymous struct { int c; } size 4
        push(&[0, KIND_STRUCT << 24 | 1, 4, s("c"), 1, 0]);
        // 3: anonymous union { int b; struct 2; } size 4
        push(&[0, KIND_UNION << 24 | 2, 4, s("b"), 1, 0, 0, 2, 0]);
        // 4: struct outer { int a; union 3 at byte 8; } size 12
        push(&[s("outer"), KIND_STRUCT << 24 | 2, 12, s("a"), 1, 0, 0, 3, 64]);
        let mut data = Vec::new();
        data.extend_from_slice(&MAGIC.to_le_bytes());
        data.extend_from_slice(&[1, 0]);
        for w in [24u32, 0, types.len() as u32, types.len() as u32, strings.len() as u32] {
            data.extend_from_slice(&w.to_le_bytes());
        }
        data.extend_from_slice(&types);
        data.extend_from_slice(&strings);
        data
    }

    #[test]
    fn nested_anonymous_members() {
        let b = Btf::parse(sample()).unwrap();
        assert_eq!(b.member_offset("outer", "a"), Some(0));
        assert_eq!(b.member_offset("outer", "b"), Some(8));
        assert_eq!(b.member_offset("outer", "c"), Some(8));
        assert_eq!(b.member_offset("outer", "nope"), None);
        assert_eq!(b.member_offset("missing", "a"), None);
        assert_eq!(b.struct_size("outer"), Some(12));
    }

    /// `struct bits { int x:3; int y; }`, with the kind flag that puts
    /// each member's bitfield size in the top 8 bits of its offset.
    #[test]
    fn bitfields_have_no_byte_offset() {
        let strings = b"\0int\0bits\0x\0y\0".to_vec();
        let words: [u32; 10] = [1, KIND_INT << 24, 4, 32, 5, 1 << 31 | KIND_STRUCT << 24 | 2, 8, 10, 1, 3 << 24];
        let mut types: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        types.extend([12u32, 1, 32].iter().flat_map(|w| w.to_le_bytes()));
        let mut data = Vec::new();
        data.extend_from_slice(&MAGIC.to_le_bytes());
        data.extend_from_slice(&[1, 0]);
        for w in [24u32, 0, types.len() as u32, types.len() as u32, strings.len() as u32] {
            data.extend_from_slice(&w.to_le_bytes());
        }
        data.extend_from_slice(&types);
        data.extend_from_slice(&strings);
        let b = Btf::parse(data).unwrap();
        assert_eq!(b.member_offset("bits", "x"), None);
        assert_eq!(b.member_offset("bits", "y"), Some(4));
    }

    #[test]
    fn rejects_garbage() {
        assert!(Btf::parse(vec![0; 8]).is_err());
    }

    /// Against this machine's kernel, when its BTF is readable.
    #[test]
    fn running_kernel_offsets() {
        let Ok(b) = Btf::load() else { return };
        let task = b.struct_size("task_struct").unwrap();
        for (_, s, m) in keye_common::offsets::ALL {
            if let Some(off) = b.member_offset(s, m) {
                assert!(off < b.struct_size(s).unwrap(), "{s}.{m}");
            }
        }
        let tgid = b.member_offset("task_struct", "tgid").unwrap();
        assert!(tgid > 0 && tgid < task);
        let start = b.member_offset("mm_struct", "arg_start").unwrap();
        assert_eq!(b.member_offset("mm_struct", "arg_end"), Some(start + 8));
        assert!(b.has_func("tcp_sendmsg"));
        // Embedded structs: f_path is a struct path { vfsmount *mnt; dentry *dentry; }.
        let f_path = b.member_offset("file", "f_path").unwrap();
        assert_eq!(b.member_offset("file", "f_path.dentry"), Some(f_path + 8));
        let d_name = b.member_offset("dentry", "d_name").unwrap();
        assert_eq!(b.member_offset("dentry", "d_name.name"), Some(d_name + 8));
        for f in
            ["security_file_open", "security_inode_rename", "security_inode_symlink", "commit_creds", "ptrace_attach"]
        {
            assert!(b.has_func(f), "{f}");
        }
        assert_eq!(b.param_index("commit_creds", "new"), Some(0));
        assert_eq!(b.param_index("security_inode_rename", "new_dentry"), Some(3));
        // One further since Linux 7.4, which passes the mount's id map first.
        let idmap = b.param_index("security_inode_symlink", "idmap").is_some();
        assert_eq!(b.param_index("security_inode_symlink", "dentry"), Some(if idmap { 2 } else { 1 }));
        assert_eq!(b.param_index("commit_creds", "nope"), None);
        assert_eq!(b.param_index("no_such_function", "new"), None);
        assert!(b.has_tracepoint("sched_process_exec"));
        assert!(!b.has_tracepoint("tcp_sendmsg"));
        // Kernels with the socket tracepoints (6.3) have plain u16 sk_type
        // and sk_protocol, not bitfields: both have an offset.
        if b.has_tracepoint("sock_send_length") {
            for m in ["sk_type", "sk_protocol", "__sk_common.skc_family"] {
                assert!(b.member_offset("sock", m).is_some(), "sock.{m}");
            }
        }
    }
}
