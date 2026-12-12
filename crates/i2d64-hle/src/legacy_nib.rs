/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

//! Legacy binary-plist nib bootstrap for UIKit windows, views and outlets.

use crate::objc::{msg_send_0, msg_send_1};
use i2d64_core::env::Environment;
use i2d64_core::mem::GuestUSize;
use i2d64_ipa::plist::{parse, Value};
use std::collections::HashMap;
use std::path::Path;

pub(crate) const FRAME_KEYS: [&str; 4] = ["nibX", "nibY", "nibWidth", "nibHeight"];

struct Archive<'a> {
    objects: &'a [Value],
    top: &'a Value,
}

impl<'a> Archive<'a> {
    fn get(&self, index: &Value) -> Option<&'a Value> {
        // The plist reader represents binary-plist UIDs as integers.
        match index {
            Value::Integer(index) => self.objects.get(usize::try_from(*index).ok()?),
            _ => None,
        }
    }

    fn string(&self, record: &Value, key: &str) -> Option<&'a str> {
        self.get(record.get(key)?)?.as_str()
    }

    fn class(&self, record: &Value) -> Option<&'a str> {
        self.get(record.get("$class")?)?.get("$classname")?.as_str()
    }

    fn list(&self, key: &str) -> Option<&'a [Value]> {
        self.get(self.top.get(key)?)?
            .get("NS.objects")?
            .as_array()
            .map(Vec::as_slice)
    }

    fn frame(&self, record: &Value) -> Option<[f64; 4]> {
        fn numbers(text: &str) -> impl Iterator<Item = f64> + '_ {
            text.split(['{', '}', ',', ' '])
                .filter_map(|part| part.parse().ok())
        }
        fn geometry(data: &Value) -> Option<Vec<f64>> {
            let Value::Data(raw) = data else { return None };
            let raw = raw.strip_prefix(&[7])?;
            if raw.len() % 8 != 0 {
                return None;
            }
            Some(
                raw.chunks_exact(8)
                    .map(|part| f64::from_le_bytes(part.try_into().unwrap()))
                    .collect(),
            )
        }
        let bounds = geometry(record.get("UIBounds")?)
            .or_else(|| Some(numbers(self.string(record, "UIBounds")?).collect()))?;
        let mut bounds = bounds.into_iter();
        let [x, y, width, height] = [
            bounds.next()?,
            bounds.next()?,
            bounds.next()?,
            bounds.next()?,
        ];
        let mut center = record
            .get("UICenter")
            .and_then(geometry)
            .unwrap_or_else(|| {
                self.string(record, "UICenter")
                    .into_iter()
                    .flat_map(numbers)
                    .collect()
            })
            .into_iter();
        let left = center.next().map_or(x, |cx| cx - width / 2.0);
        let top = center.next().map_or(y, |cy| cy - height / 2.0);
        [left, top, width, height]
            .iter()
            .all(|n| n.is_finite())
            .then_some([left, top, width, height])
    }
}

pub(crate) fn load_main_nib(env: &mut Environment, owner: GuestUSize) {
    let Some(path) = env
        .app_bundle
        .as_ref()
        .map(|bundle| bundle.join("Info.plist"))
    else {
        return;
    };
    let Some(info) = std::fs::read(path)
        .ok()
        .and_then(|bytes| parse(&bytes).ok())
    else {
        return;
    };
    if let Some(name) = info.get("NSMainNibFile").and_then(Value::as_str) {
        load_nib(env, name, owner);
    }
}

pub(crate) fn load_nib(env: &mut Environment, name: &str, owner: GuestUSize) {
    let path_name = Path::new(name);
    if path_name.file_name().and_then(|part| part.to_str()) != Some(name) {
        return;
    }
    let Some(bundle) = env.app_bundle.as_ref() else {
        return;
    };
    let nib_name = if name.ends_with(".nib") {
        name.to_owned()
    } else {
        format!("{name}.nib")
    };
    let value = ["", "Base.lproj", "en.lproj"].iter().find_map(|directory| {
        let path = bundle.join(directory).join(&nib_name);
        let path = if path.is_dir() {
            path.join("objects.nib")
        } else {
            path
        };
        let bytes = std::fs::read(path).ok()?;
        if bytes.starts_with(b"NIBArchive") {
            parse_nib_archive(&bytes)
        } else {
            parse(&bytes).ok()
        }
    });
    if let Some(value) = value {
        if bind_archive(env, &value, owner).is_some() {
            i2d64_log::log_info!("loaded UIKit nib {nib_name}");
        }
    }
}

// Normalize the compact UIKit archive to the records consumed by bind_archive.
fn parse_nib_archive(bytes: &[u8]) -> Option<Value> {
    fn take<'a>(data: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
        let (head, tail) = data.split_at_checked(len)?;
        *data = tail;
        Some(head)
    }
    fn word(data: &[u8]) -> Option<usize> {
        Some(u32::from_le_bytes(data.get(..4)?.try_into().ok()?) as usize)
    }
    fn var(data: &mut &[u8]) -> Option<usize> {
        let mut value = 0;
        for shift in (0..32).step_by(7) {
            let byte = take(data, 1)?[0];
            value |= usize::from(byte & 0x7f) << shift;
            if byte & 0x80 != 0 {
                return Some(value);
            }
        }
        None
    }
    fn table(bytes: &[u8], offset: usize) -> Option<(usize, &[u8])> {
        let count = word(bytes.get(offset..)?)?;
        let start = word(bytes.get(offset + 4..)?)?;
        (count <= bytes.len()).then_some((count, bytes.get(start..)?))
    }
    let (object_count, mut objects) = table(bytes, 18)?;
    let (key_count, mut key_data) = table(bytes, 26)?;
    let (value_count, mut value_data) = table(bytes, 34)?;
    let (class_count, mut class_data) = table(bytes, 42)?;
    let mut keys = Vec::new();
    for _ in 0..key_count {
        let len = var(&mut key_data)?;
        keys.push(std::str::from_utf8(take(&mut key_data, len)?).ok()?);
    }
    let mut classes = Vec::new();
    for _ in 0..class_count {
        let len = var(&mut class_data)?;
        let extras = var(&mut class_data)?.checked_mul(4)?;
        take(&mut class_data, extras)?;
        let name = take(&mut class_data, len)?.strip_suffix(b"\0")?;
        classes.push(std::str::from_utf8(name).ok()?);
    }
    let mut values = Vec::new();
    for _ in 0..value_count {
        let key = *keys.get(var(&mut value_data)?)?;
        let kind = take(&mut value_data, 1)?[0];
        let value = match kind {
            0..=3 => {
                take(&mut value_data, 1 << kind)?;
                None
            }
            4 | 5 | 9 => None,
            6 | 7 => {
                take(&mut value_data, if kind == 6 { 4 } else { 8 })?;
                None
            }
            8 => {
                let len = var(&mut value_data)?;
                let raw = take(&mut value_data, len)?;
                Some(Value::Data(raw.to_vec()))
            }
            10 => Some(Value::Integer(word(take(&mut value_data, 4)?)? as i64)),
            _ => return None,
        };
        values.push((key, value));
    }

    let mut records = Vec::new();
    for _ in 0..object_count {
        let class_index = var(&mut objects)?;
        let class = *classes.get(class_index)?;
        let start = var(&mut objects)?;
        let count = var(&mut objects)?;
        let fields = values.get(start..start.checked_add(count)?)?;
        let record = match class {
            "NSString" => fields
                .iter()
                .find_map(|(key, value)| {
                    if let ("NS.bytes", Some(Value::Data(raw))) = (*key, value) {
                        Some(Value::String(std::str::from_utf8(raw).ok()?.to_owned()))
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| Value::String(String::new())),
            "NSArray" | "NSMutableArray" => Value::Dict(vec![(
                "NS.objects".into(),
                Value::Array(
                    fields
                        .iter()
                        .filter_map(|(key, value)| {
                            (*key == "UINibEncoderEmptyKey")
                                .then(|| value.clone())
                                .flatten()
                        })
                        .collect(),
                ),
            )]),
            _ => {
                let index = object_count.checked_add(class_index)?;
                let mut out = vec![("$class".into(), Value::Integer(index as i64))];
                for (key, value) in fields {
                    if let Some(value) = value {
                        out.push(((*key).into(), value.clone()));
                    }
                }
                Value::Dict(out)
            }
        };
        records.push(record);
    }
    let top = records.first()?.clone();
    for class in classes {
        records.push(Value::Dict(vec![(
            "$classname".into(),
            Value::String(class.into()),
        )]));
    }
    Some(Value::Dict(vec![
        ("$archiver".into(), Value::String("NSKeyedArchiver".into())),
        ("$objects".into(), Value::Array(records)),
        ("$top".into(), top),
    ]))
}

fn bind_archive(env: &mut Environment, root: &Value, owner: GuestUSize) -> Option<()> {
    if root.get("$archiver")?.as_str()? != "NSKeyedArchiver" {
        return None;
    }
    let archive = Archive {
        objects: root.get("$objects")?.as_array()?,
        top: root.get("$top")?,
    };
    let records = archive
        .list("UINibObjectsKey")
        .or_else(|| archive.list("UINibTopLevelObjectsKey"))?;
    let mut addresses = HashMap::new();
    let mut created = Vec::new();
    for item in records {
        let Some(record) = archive.get(item) else {
            continue;
        };
        let Some(class) = archive.class(record) else {
            continue;
        };
        let index = item.as_i64()?;
        if addresses.contains_key(&index) {
            continue;
        }
        if class == "UIProxyObject" {
            if archive.string(record, "UIProxiedObjectIdentifier") == Some("IBFilesOwner") {
                addresses.insert(index, owner);
            }
            continue;
        }
        let original = archive
            .string(record, "UIOriginalClassName")
            .unwrap_or(class);
        let class_name = archive.string(record, "UIClassName").unwrap_or(class);
        if !crate::state(env).objc.classes.contains_key(class_name) {
            continue;
        }
        let object = crate::objc::alloc_constructed_object(env, class_name);
        let initialized = if let Some(frame) = archive.frame(record) {
            let objc = &mut crate::state(env).objc;
            let coder = objc.alloc_object("NSCoder");
            if let Some(state) = objc.objects.get_mut(&coder) {
                for (key, value) in FRAME_KEYS.into_iter().zip(frame) {
                    state.props.insert(key.to_owned(), value.to_bits());
                }
            }
            msg_send_1(env, object, "initWithCoder:", coder)
        } else {
            msg_send_0(env, object, "init")
        };
        if initialized == 0 {
            continue;
        }
        if original == "UIViewController" {
            if let Some(name) = archive.string(record, "UINibName") {
                let objc = &mut crate::state(env).objc;
                let name = objc.alloc_nsstring(name);
                if let Some(object) = objc.objects.get_mut(&initialized) {
                    object.props.insert("nibName".to_string(), name);
                }
            }
        }
        addresses.insert(index, initialized);
        created.push(initialized);
    }

    for item in archive.list("UINibConnectionsKey").unwrap_or_default() {
        let Some(record) = archive.get(item) else {
            continue;
        };
        if archive.class(record) != Some("UIRuntimeOutletConnection") {
            continue;
        }
        let outlet = |key| {
            record
                .get(key)
                .and_then(Value::as_i64)
                .and_then(|index| addresses.get(&index))
                .copied()
        };
        let (Some(source), Some(destination), Some(label)) = (
            outlet("UISource"),
            outlet("UIDestination"),
            archive.string(record, "UILabel"),
        ) else {
            continue;
        };
        let mut chars = label.chars();
        if let Some(first) = chars.next() {
            let setter = format!("set{}{}:", first.to_uppercase(), chars.as_str());
            msg_send_1(env, source, &setter, destination);
        }
    }
    for object in created {
        msg_send_0(env, object, "awakeFromNib");
    }
    for window in archive.list("UINibVisibleWindowsKey").unwrap_or_default() {
        if let Some(&window) = window.as_i64().and_then(|index| addresses.get(&index)) {
            msg_send_0(env, window, "makeKeyAndVisible");
        }
    }
    Some(())
}
