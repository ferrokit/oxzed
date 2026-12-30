//! What someone who holds an archive, but none of its passwords, can do to
//! it: `_ctlfile` is only protected by a key every archive shares, and the
//! container is an ordinary compound file.

// Each test file uses its own part of this.
#![allow(dead_code)]

use std::io::Write;
use std::path::Path;

use oxzed::tlv::Tlv;

/// Rewrites the archive with its `_ctlfile` changed by `change`, and
/// everything else as it was: the catalog, the `_seals` property and every
/// stream. No password is involved.
pub(crate) fn rewrite_ctlfile(path: &Path, change: impl FnOnce(&mut Tlv)) {
    rewrite(path, |ctlfile, _| change(ctlfile));
}

/// Rewrites the archive with its `_ctlfile` and its `_catalog` changed by
/// `change`, and everything else as it was. No password is involved.
pub(crate) fn rewrite(path: &Path, change: impl FnOnce(&mut Tlv, &mut Tlv)) {
    let mut container = oxzed::cfb::Container::open(path).expect("container");
    let props =
        oxzed::oleps::parse(&container.metadata_stream().expect("metadata")).expect("property set");

    let plain = oxzed::meta::deobfuscate_ctlfile(props.get("_ctlfile").expect("_ctlfile"))
        .expect("the static key opens _ctlfile");
    let mut ctlfile = Tlv::parse(&plain).expect("fields");
    let mut catalog = Tlv::parse(props.get("_catalog").expect("_catalog")).expect("entries");
    change(&mut ctlfile, &mut catalog);
    let ctlfile = oxzed::meta::obfuscate_ctlfile(&ctlfile.encode()).expect("obfuscation");

    let metadata =
        oxzed::oleps::build_with_seals(&ctlfile, &catalog.encode(), props.get("_seals").ok())
            .expect("property set");

    let metadata_path = format!("/{}", oxzed::cfb::METADATA_STREAM);
    let mut nodes = Vec::new();
    for (node, is_stream) in container.tree() {
        if node == metadata_path {
            continue;
        }
        let data = is_stream.then(|| {
            container
                .read_stream(&node)
                .expect("stream")
                .expect("a listed stream exists")
        });
        nodes.push((node, data));
    }
    drop(container);

    let mut out = cfb::create(path).expect("new container");
    out.create_stream(oxzed::cfb::METADATA_STREAM)
        .expect("metadata stream")
        .write_all(&metadata)
        .expect("metadata");
    for (node, data) in nodes {
        match data {
            None => out.create_storage_all(&node).expect("storage"),
            Some(data) => out
                .create_stream(&node)
                .expect("stream")
                .write_all(&data)
                .expect("stream data"),
        }
    }
    out.flush().expect("flush");
}

/// The block that holds the wrapped seal key.
pub(crate) const SEAL_KEY_BLOCK: oxzed::tlv::Tag = oxzed::tlv::Tag::new([0x80, 0x1c, 0x06, 0x00]);

/// The list of accesses, and the salt a password access derives its key with.
const ACCESS_LIST: oxzed::tlv::Tag = oxzed::tlv::Tag::new([0x80, 0x14, 0x06, 0x00]);
pub(crate) const PBE_SALT: oxzed::tlv::Tag = oxzed::tlv::Tag::new([0x80, 0x76, 0x05, 0x00]);

/// Takes the field `tag` out of every access of a `_ctlfile`.
pub(crate) fn drop_from_accesses(ctlfile: &mut Tlv, tag: oxzed::tlv::Tag) {
    for list in ctlfile.fields.iter_mut().filter(|f| f.tag == ACCESS_LIST) {
        let mut accesses = Tlv::parse(&list.value).expect("accesses");
        for access in &mut accesses.fields {
            let mut fields = Tlv::parse(&access.value).expect("access");
            fields.fields.retain(|f| f.tag != tag);
            access.value = fields.encode();
        }
        list.value = accesses.encode();
    }
}
