//! Turns an `.ico` file into a Windows resource file (`.res`) holding it as
//! the program's icon, so the MSVC linker can embed it in the `.exe` with no
//! resource compiler and no extra crate. Used by `crates/desktop/build.rs`
//! and unit-tested in the library (`logo.rs`).
//!
//! A `.res` file is a list of entries: a 32-byte header (data size, header
//! size, type and name as ordinals, flags, language) and the data padded to
//! four bytes, after one empty entry. The icon is one `RT_ICON` per image
//! (the image bytes as in the `.ico`, PNG or BMP) and one `RT_GROUP_ICON`
//! naming them, which is what Explorer shows.

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const LANG_EN_US: u16 = 0x0409;

/// The `.res` bytes for `ico`, or why it is not an icon file.
pub fn ico_to_res(ico: &[u8]) -> Result<Vec<u8>, String> {
    let u16_at = |i: usize| -> Result<u16, String> {
        ico.get(i..i + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or_else(|| "icon file cut short".to_string())
    };
    let u32_at = |i: usize| -> Result<u32, String> {
        ico.get(i..i + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| "icon file cut short".to_string())
    };
    if u16_at(0)? != 0 || u16_at(2)? != 1 {
        return Err("not an icon file".into());
    }
    let count = u16_at(4)?;
    if count == 0 {
        return Err("icon file without images".into());
    }
    let mut res = Vec::new();
    entry(&mut res, 0, 0, 0, &[]);
    let mut group = Vec::new();
    group.extend_from_slice(&0u16.to_le_bytes());
    group.extend_from_slice(&1u16.to_le_bytes());
    group.extend_from_slice(&count.to_le_bytes());
    for k in 0..count {
        let d = 6 + 16 * k as usize;
        let size = u32_at(d + 8)? as usize;
        let offset = u32_at(d + 12)? as usize;
        let image = ico
            .get(offset..offset.saturating_add(size))
            .ok_or_else(|| format!("icon image {k} outside the file"))?;
        let id = k + 1;
        entry(&mut res, RT_ICON, id, 0x1010, image);
        // GRPICONDIRENTRY: the .ico entry's first 12 bytes, then the id.
        group.extend_from_slice(&ico[d..d + 12]);
        group.extend_from_slice(&id.to_le_bytes());
    }
    entry(&mut res, RT_GROUP_ICON, 1, 0x1030, &group);
    Ok(res)
}

fn entry(res: &mut Vec<u8>, kind: u16, name: u16, flags: u16, data: &[u8]) {
    let lang = if kind == 0 { 0 } else { LANG_EN_US };
    res.extend_from_slice(&(data.len() as u32).to_le_bytes());
    res.extend_from_slice(&32u32.to_le_bytes());
    res.extend_from_slice(&[0xff, 0xff]);
    res.extend_from_slice(&kind.to_le_bytes());
    res.extend_from_slice(&[0xff, 0xff]);
    res.extend_from_slice(&name.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes()); // data version
    res.extend_from_slice(&flags.to_le_bytes());
    res.extend_from_slice(&lang.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes()); // version
    res.extend_from_slice(&0u32.to_le_bytes()); // characteristics
    res.extend_from_slice(data);
    while !res.len().is_multiple_of(4) {
        res.push(0);
    }
}
