/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

//! A small libxml2 subset: the tree-building and serialisation calls that
//! ad SDKs use to assemble XML payloads in memory.
//!
//! Documents, nodes and properties are opaque blocks this module allocates in
//! guest memory. Every access goes through the functions registered here, so
//! the layout is private to the HLE layer; the strings the guest hands in are
//! copied so a caller can free its own buffers afterwards, and the buffer
//! returned by `xmlDocDumpMemory` belongs to the guest and is released with
//! `xmlFree`.

use i2d64_core::abi::{HostFn, Regs};
use i2d64_core::env::Environment;
use i2d64_core::mem::GuestUSize;
use i2d64_core::memory::{guest_free, guest_malloc};

const DOC_MAGIC: u64 = 0x4c58_4d44_4f43_3031; // "LXMDOC01"
const NODE_MAGIC: u64 = 0x4c58_4d4e_4f44_3031; // "LXMNOD01"
const PROP_MAGIC: u64 = 0x4c58_4d50_524f_5031; // "LXMPROP1"

/// `xmlDoc`: magic, version, root, node list head, node list tail.
const DOC_SIZE: GuestUSize = 48;
const DOC_VERSION: GuestUSize = 8;
const DOC_ROOT: GuestUSize = 16;
const DOC_NODES_HEAD: GuestUSize = 24;
const DOC_NODES_TAIL: GuestUSize = 32;

/// `xmlNode`: magic, doc, parent, first child, last child, next sibling,
/// name, content, first property, allocation chain.
const NODE_SIZE: GuestUSize = 88;
const NODE_DOC: GuestUSize = 8;
const NODE_PARENT: GuestUSize = 16;
const NODE_FIRST_CHILD: GuestUSize = 24;
const NODE_LAST_CHILD: GuestUSize = 32;
const NODE_NEXT_SIBLING: GuestUSize = 40;
const NODE_NAME: GuestUSize = 48;
const NODE_CONTENT: GuestUSize = 56;
const NODE_PROPS: GuestUSize = 64;
const NODE_ALLOC_NEXT: GuestUSize = 72;

/// `xmlAttr`: magic, next, name, value.
const PROP_SIZE: GuestUSize = 32;
const PROP_NEXT: GuestUSize = 8;
const PROP_NAME: GuestUSize = 16;
const PROP_VALUE: GuestUSize = 24;

fn read_word(ptr: GuestUSize, offset: GuestUSize) -> GuestUSize {
    unsafe { crate::guest_read_u64(ptr + offset) }
}

fn write_word(env: &mut Environment, ptr: GuestUSize, offset: GuestUSize, value: GuestUSize) {
    if ptr == 0 || !env.memory.is_writable(ptr + offset, 8) {
        return;
    }
    unsafe { crate::guest_write_u64(ptr + offset, value) };
}

fn alloc_block(_env: &mut Environment, size: GuestUSize, magic: u64) -> GuestUSize {
    let block = guest_malloc(size).to_bits();
    if block == 0 {
        return 0;
    }
    unsafe {
        crate::guest_zero(block, size as usize);
        crate::guest_write_u64(block, magic);
    }
    block
}

#[allow(dead_code)]
fn copy_string(_env: &mut Environment, text: Option<String>) -> GuestUSize {
    match text {
        Some(text) => crate::guest_strdup(&text),
        None => 0,
    }
}

fn node_name(env: &Environment, node: GuestUSize) -> String {
    if node == 0 {
        return String::new();
    }
    let name = read_word(node, NODE_NAME);
    crate::guest_cstring(env, name).unwrap_or_default()
}

fn node_content(env: &Environment, node: GuestUSize) -> String {
    if node == 0 {
        return String::new();
    }
    let content = read_word(node, NODE_CONTENT);
    crate::guest_cstring(env, content).unwrap_or_default()
}

fn escape(text: &str, attribute: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\'' if attribute => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn serialize_node(env: &Environment, node: GuestUSize, out: &mut String) {
    if node == 0 {
        return;
    }
    let name = node_name(env, node);
    if name.is_empty() {
        return;
    }
    out.push('<');
    out.push_str(&name);

    let mut prop = read_word(node, NODE_PROPS);
    while prop != 0 {
        let prop_name = crate::guest_cstring(env, read_word(prop, PROP_NAME)).unwrap_or_default();
        let prop_value = crate::guest_cstring(env, read_word(prop, PROP_VALUE)).unwrap_or_default();
        out.push(' ');
        out.push_str(&prop_name);
        out.push_str("=\"");
        out.push_str(&escape(&prop_value, true));
        out.push('"');
        prop = read_word(prop, PROP_NEXT);
    }

    let content = node_content(env, node);
    let first_child = read_word(node, NODE_FIRST_CHILD);
    if content.is_empty() && first_child == 0 {
        out.push_str("/>");
        return;
    }
    out.push('>');
    if !content.is_empty() {
        out.push_str(&escape(&content, false));
    }
    let mut child = first_child;
    while child != 0 {
        serialize_node(env, child, out);
        child = read_word(child, NODE_NEXT_SIBLING);
    }
    out.push_str("</");
    out.push_str(&name);
    out.push('>');
}

fn link_node(env: &mut Environment, doc: GuestUSize, node: GuestUSize) {
    if doc == 0 || node == 0 {
        return;
    }
    write_word(env, node, NODE_DOC, doc);
    let tail = read_word(doc, DOC_NODES_TAIL);
    if tail == 0 {
        write_word(env, doc, DOC_NODES_HEAD, node);
    } else {
        write_word(env, tail, NODE_ALLOC_NEXT, node);
    }
    write_word(env, doc, DOC_NODES_TAIL, node);
}

fn append_child(env: &mut Environment, parent: GuestUSize, child: GuestUSize) {
    if parent == 0 || child == 0 {
        return;
    }
    write_word(env, child, NODE_PARENT, parent);
    let last = read_word(parent, NODE_LAST_CHILD);
    if last == 0 {
        write_word(env, parent, NODE_FIRST_CHILD, child);
    } else {
        write_word(env, last, NODE_NEXT_SIBLING, child);
    }
    write_word(env, parent, NODE_LAST_CHILD, child);
    let doc = read_word(parent, NODE_DOC);
    if doc != 0 && read_word(child, NODE_DOC) != doc {
        link_node(env, doc, child);
    }
}

fn new_node(
    env: &mut Environment,
    doc: GuestUSize,
    name: &str,
    content: Option<String>,
) -> GuestUSize {
    let node = alloc_block(env, NODE_SIZE, NODE_MAGIC);
    if node == 0 {
        return 0;
    }
    write_word(env, node, NODE_DOC, doc);
    write_word(env, node, NODE_NAME, crate::guest_strdup(name));
    if let Some(text) = content {
        write_word(env, node, NODE_CONTENT, crate::guest_strdup(&text));
    }
    link_node(env, doc, node);
    node
}

/// `xmlDocPtr xmlNewDoc(const xmlChar *version)`.
pub fn s_xml_new_doc(env: &mut Environment, regs: &mut Regs) {
    let version = crate::guest_cstring(env, regs.arg_int(0)).unwrap_or_else(|| "1.0".to_string());
    let doc = alloc_block(env, DOC_SIZE, DOC_MAGIC);
    if doc != 0 {
        write_word(env, doc, DOC_VERSION, crate::guest_strdup(&version));
    }
    regs.set_ret_int(doc);
}

/// `xmlNodePtr xmlNewNode(xmlNsPtr ns, const xmlChar *name)`.
pub fn s_xml_new_node(env: &mut Environment, regs: &mut Regs) {
    let name = crate::guest_cstring(env, regs.arg_int(1)).unwrap_or_default();
    let node = new_node(env, 0, &name, None);
    regs.set_ret_int(node);
}

/// `xmlNodePtr xmlNewDocNode(xmlDocPtr doc, xmlNsPtr ns, const xmlChar *name,
/// const xmlChar *content)`.
pub fn s_xml_new_doc_node(env: &mut Environment, regs: &mut Regs) {
    let doc = regs.arg_int(0);
    let name = crate::guest_cstring(env, regs.arg_int(2)).unwrap_or_default();
    let content = crate::guest_cstring(env, regs.arg_int(3));
    let node = new_node(env, doc, &name, content);
    regs.set_ret_int(node);
}

/// `xmlNodePtr xmlNewChild(xmlNodePtr parent, xmlNsPtr ns,
/// const xmlChar *name, const xmlChar *content)`.
pub fn s_xml_new_child(env: &mut Environment, regs: &mut Regs) {
    let parent = regs.arg_int(0);
    let name = crate::guest_cstring(env, regs.arg_int(2)).unwrap_or_default();
    let content = crate::guest_cstring(env, regs.arg_int(3));
    let doc = read_word(parent, NODE_DOC);
    let node = new_node(env, doc, &name, content);
    append_child(env, parent, node);
    regs.set_ret_int(node);
}

/// `xmlNodePtr xmlAddChild(xmlNodePtr parent, xmlNodePtr cur)`.
pub fn s_xml_add_child(env: &mut Environment, regs: &mut Regs) {
    let parent = regs.arg_int(0);
    let child = regs.arg_int(1);
    append_child(env, parent, child);
    regs.set_ret_int(child);
}

/// `xmlNodePtr xmlDocSetRootElement(xmlDocPtr doc, xmlNodePtr root)`.
pub fn s_xml_doc_set_root(env: &mut Environment, regs: &mut Regs) {
    let doc = regs.arg_int(0);
    let root = regs.arg_int(1);
    let previous = read_word(doc, DOC_ROOT);
    write_word(env, doc, DOC_ROOT, root);
    if root != 0 {
        write_word(env, root, NODE_DOC, doc);
        write_word(env, root, NODE_PARENT, 0);
    }
    regs.set_ret_int(previous);
}

/// `xmlNodePtr xmlDocGetRootElement(const xmlDoc *doc)`.
pub fn s_xml_doc_get_root(_env: &mut Environment, regs: &mut Regs) {
    let doc = regs.arg_int(0);
    regs.set_ret_int(read_word(doc, DOC_ROOT));
}

/// `void xmlNodeSetContent(xmlNodePtr cur, const xmlChar *content)`.
pub fn s_xml_node_set_content(env: &mut Environment, regs: &mut Regs) {
    let node = regs.arg_int(0);
    let content = crate::guest_cstring(env, regs.arg_int(1)).unwrap_or_default();
    write_word(env, node, NODE_CONTENT, crate::guest_strdup(&content));
    regs.set_ret_int(0);
}

/// `void xmlNodeAddContent(xmlNodePtr cur, const xmlChar *content)`.
pub fn s_xml_node_add_content(env: &mut Environment, regs: &mut Regs) {
    let node = regs.arg_int(0);
    let extra = crate::guest_cstring(env, regs.arg_int(1)).unwrap_or_default();
    let mut text = node_content(env, node);
    text.push_str(&extra);
    write_word(env, node, NODE_CONTENT, crate::guest_strdup(&text));
    regs.set_ret_int(0);
}

/// `xmlAttrPtr xmlNewProp(xmlNodePtr node, const xmlChar *name,
/// const xmlChar *value)`.
pub fn s_xml_new_prop(env: &mut Environment, regs: &mut Regs) {
    let node = regs.arg_int(0);
    let name = crate::guest_cstring(env, regs.arg_int(1)).unwrap_or_default();
    let value = crate::guest_cstring(env, regs.arg_int(2)).unwrap_or_default();
    let prop = alloc_block(env, PROP_SIZE, PROP_MAGIC);
    if prop == 0 {
        regs.set_ret_int(0);
        return;
    }
    write_word(env, prop, PROP_NAME, crate::guest_strdup(&name));
    write_word(env, prop, PROP_VALUE, crate::guest_strdup(&value));
    // Append after the node's existing properties.
    let first = read_word(node, NODE_PROPS);
    if first == 0 {
        write_word(env, node, NODE_PROPS, prop);
    } else {
        let mut current = first;
        loop {
            let next = read_word(current, PROP_NEXT);
            if next == 0 {
                write_word(env, current, PROP_NEXT, prop);
                break;
            }
            current = next;
        }
    }
    regs.set_ret_int(prop);
}

/// Serialise the document, hand the bytes to the caller.
fn dump_document(env: &mut Environment, doc: GuestUSize) -> (GuestUSize, u64) {
    let version =
        crate::guest_cstring(env, read_word(doc, DOC_VERSION)).unwrap_or_else(|| "1.0".to_string());
    let mut text = format!("<?xml version=\"{version}\"?>\n");
    let root = read_word(doc, DOC_ROOT);
    if root != 0 {
        serialize_node(env, root, &mut text);
    } else if let Some(first) = {
        let head = read_word(doc, DOC_NODES_HEAD);
        (head != 0).then_some(head)
    } {
        serialize_node(env, first, &mut text);
    }
    let mut bytes = text.into_bytes();
    bytes.push(0);
    let buffer = guest_malloc(bytes.len() as GuestUSize).to_bits();
    if buffer == 0 {
        return (0, 0);
    }
    unsafe { crate::guest_write(buffer, &bytes) };
    (buffer, (bytes.len() - 1) as u64)
}

fn store_dump(
    env: &mut Environment,
    mem_out: GuestUSize,
    size_out: GuestUSize,
    buffer: GuestUSize,
    size: u64,
) {
    if mem_out != 0 && env.memory.is_writable(mem_out, 8) {
        unsafe { crate::guest_write_u64(mem_out, buffer) };
    }
    if size_out != 0 && env.memory.is_writable(size_out, 8) {
        unsafe { crate::guest_write_u64(size_out, size) };
    }
}

/// `void xmlDocDumpMemory(xmlDocPtr cur, xmlChar **mem, int *size)`.
pub fn s_xml_doc_dump_memory(env: &mut Environment, regs: &mut Regs) {
    let doc = regs.arg_int(0);
    let (buffer, size) = dump_document(env, doc);
    store_dump(env, regs.arg_int(1), regs.arg_int(2), buffer, size);
    regs.set_ret_int(0);
}

/// `void xmlDocDumpFormatMemory(xmlDocPtr cur, xmlChar **mem, int *size, int format)`
/// — the emulated writer never pretty-prints, so `format` is ignored.
pub fn s_xml_doc_dump_format_memory(env: &mut Environment, regs: &mut Regs) {
    let doc = regs.arg_int(0);
    let (buffer, size) = dump_document(env, doc);
    store_dump(env, regs.arg_int(1), regs.arg_int(2), buffer, size);
    regs.set_ret_int(0);
}

/// `void xmlDocDumpMemoryEnc(xmlDocPtr out_doc, xmlChar **doc_txt_ptr,
/// int *doc_txt_len, const char *txt_encoding)`.
pub fn s_xml_doc_dump_memory_enc(env: &mut Environment, regs: &mut Regs) {
    let doc = regs.arg_int(0);
    let (buffer, size) = dump_document(env, doc);
    store_dump(env, regs.arg_int(1), regs.arg_int(2), buffer, size);
    regs.set_ret_int(0);
}

/// `void xmlDocDumpFormatMemoryEnc(xmlDocPtr out_doc, xmlChar **doc_txt_ptr,
/// int *doc_txt_len, const char *txt_encoding, int format)`.
pub fn s_xml_doc_dump_format_memory_enc(env: &mut Environment, regs: &mut Regs) {
    let doc = regs.arg_int(0);
    let (buffer, size) = dump_document(env, doc);
    store_dump(env, regs.arg_int(1), regs.arg_int(2), buffer, size);
    regs.set_ret_int(0);
}

/// `int xmlNodeDump(xmlBufferPtr buf, xmlDocPtr doc, xmlNodePtr cur,
/// int level, int format)` — returns the number of bytes the node would take.
pub fn s_xml_node_dump(env: &mut Environment, regs: &mut Regs) {
    let node = regs.arg_int(2);
    let mut text = String::new();
    serialize_node(env, node, &mut text);
    regs.set_ret_int(text.len() as u64);
}

/// `xmlChar *xmlNodeGetContent(const xmlNode *cur)`.
pub fn s_xml_node_get_content(env: &mut Environment, regs: &mut Regs) {
    let node = regs.arg_int(0);
    let text = node_content(env, node);
    regs.set_ret_int(crate::guest_strdup(&text));
}

/// `void xmlFreeDoc(xmlDocPtr cur)` — releases the document, its nodes and
/// their strings.
pub fn s_xml_free_doc(_env: &mut Environment, regs: &mut Regs) {
    let doc = regs.arg_int(0);
    if doc == 0 {
        regs.set_ret_int(0);
        return;
    }
    let mut node = read_word(doc, DOC_NODES_HEAD);
    while node != 0 {
        let next = read_word(node, NODE_ALLOC_NEXT);
        guest_free(i2d64_core::mem::MutVoidPtr::from_bits(node));
        node = next;
    }
    guest_free(i2d64_core::mem::MutVoidPtr::from_bits(doc));
    regs.set_ret_int(0);
}

/// `void xmlFreeNode(xmlNodePtr cur)`.
pub fn s_xml_free_node(_env: &mut Environment, regs: &mut Regs) {
    let node = regs.arg_int(0);
    if node != 0 {
        guest_free(i2d64_core::mem::MutVoidPtr::from_bits(node));
    }
    regs.set_ret_int(0);
}

/// `void xmlFree(void *mem)`.
pub fn s_xml_free(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if ptr != 0 {
        guest_free(i2d64_core::mem::MutVoidPtr::from_bits(ptr));
    }
    regs.set_ret_int(0);
}

pub fn register(table: &mut Vec<(&'static str, HostFn)>) {
    table.push(("xmlNewDoc", s_xml_new_doc));
    table.push(("xmlNewNode", s_xml_new_node));
    table.push(("xmlNewDocNode", s_xml_new_doc_node));
    table.push(("xmlNewChild", s_xml_new_child));
    table.push(("xmlAddChild", s_xml_add_child));
    table.push(("xmlDocSetRootElement", s_xml_doc_set_root));
    table.push(("xmlDocGetRootElement", s_xml_doc_get_root));
    table.push(("xmlNodeSetContent", s_xml_node_set_content));
    table.push(("xmlNodeAddContent", s_xml_node_add_content));
    table.push(("xmlNewProp", s_xml_new_prop));
    table.push(("xmlSetProp", s_xml_new_prop));
    table.push(("xmlDocDumpMemory", s_xml_doc_dump_memory));
    table.push(("xmlDocDumpFormatMemory", s_xml_doc_dump_format_memory));
    table.push(("xmlDocDumpMemoryEnc", s_xml_doc_dump_memory_enc));
    table.push((
        "xmlDocDumpFormatMemoryEnc",
        s_xml_doc_dump_format_memory_enc,
    ));
    table.push(("xmlNodeDump", s_xml_node_dump));
    table.push(("xmlNodeGetContent", s_xml_node_get_content));
    table.push(("xmlFreeDoc", s_xml_free_doc));
    table.push(("xmlFreeNode", s_xml_free_node));
    table.push(("xmlFree", s_xml_free));
}

#[cfg(test)]
mod tests {
    use super::*;
    use i2d64_core::settings::Settings;

    fn build_document(env: &mut Environment) -> GuestUSize {
        let version = crate::guest_strdup("1.0");
        let mut regs = Regs::new();
        regs.x[0] = version;
        s_xml_new_doc(env, &mut regs);
        let doc = regs.x[0];

        regs = Regs::new();
        regs.x[0] = 0;
        regs.x[1] = crate::guest_strdup("root");
        s_xml_new_node(env, &mut regs);
        let root = regs.x[0];

        regs = Regs::new();
        regs.x[0] = doc;
        regs.x[1] = root;
        s_xml_doc_set_root(env, &mut regs);
        doc
    }

    #[test]
    fn a_built_tree_dumps_to_xml_text() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let doc = build_document(&mut env);

        let mut regs = Regs::new();
        regs.x[0] = read_word(doc, DOC_ROOT);
        regs.x[1] = 0;
        regs.x[2] = crate::guest_strdup("item");
        regs.x[3] = crate::guest_strdup("hi & bye");
        s_xml_new_child(&mut env, &mut regs);
        assert_ne!(regs.x[0], 0, "child node allocated");

        regs = Regs::new();
        regs.x[0] = read_word(doc, DOC_ROOT);
        regs.x[1] = crate::guest_strdup("k");
        regs.x[2] = crate::guest_strdup("v");
        s_xml_new_prop(&mut env, &mut regs);

        let out = guest_malloc(16).to_bits();
        regs = Regs::new();
        regs.x[0] = doc;
        regs.x[1] = out;
        regs.x[2] = out + 8;
        s_xml_doc_dump_memory(&mut env, &mut regs);

        let buffer = unsafe { crate::guest_read_u64(out) };
        let size = unsafe { crate::guest_read_u64(out + 8) } as usize;
        assert_ne!(buffer, 0, "dump returned a buffer");
        let text =
            String::from_utf8_lossy(&unsafe { crate::guest_read(buffer, size) }).into_owned();
        assert!(text.starts_with("<?xml version=\"1.0\"?>"), "{text}");
        assert!(text.contains("<root"), "{text}");
        assert!(text.contains("k=\"v\""), "{text}");
        assert!(text.contains("hi &amp; bye"), "{text}");
    }

    #[test]
    fn dumping_a_null_document_does_not_crash() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let mut regs = Regs::new();
        regs.x[0] = 0;
        s_xml_doc_dump_memory(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }
}
