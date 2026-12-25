//! Prints the TLV tree of an archive's `_ctlfile`, `_catalog` and `_seals`:
//! tags and lengths, values only when short. Meant for `diff`, to see what one
//! client version writes that another does not.
//!
//! usage: tlv_tree <archive.zed>

use oxzed::tlv::Tlv;

fn walk(data: &[u8], depth: usize) {
    let Ok(tlv) = Tlv::parse(data) else {
        println!("{}(unparsable, {} bytes)", "  ".repeat(depth), data.len());
        return;
    };
    for f in &tlv.fields {
        let tag = f.tag.0;
        let name: String = tag.iter().map(|b| format!("{b:02x}")).collect();
        // The third byte is the value's type; 06 is a nested block.
        if tag[2] == 0x06 {
            println!("{}{name} {{", "  ".repeat(depth));
            walk(&f.value, depth + 1);
            println!("{}}}", "  ".repeat(depth));
        } else if tag[2] == 0x02 && f.value.len() <= 8 {
            let v: String = f.value.iter().map(|b| format!("{b:02x}")).collect();
            println!("{}{name} = {v}", "  ".repeat(depth));
        } else {
            println!("{}{name} [{} bytes]", "  ".repeat(depth), f.value.len());
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: tlv_tree <archive.zed>")?;
    let mut c = oxzed::cfb::Container::open(std::path::Path::new(&path))?;
    let props = oxzed::oleps::parse(&c.metadata_stream()?)?;
    for name in ["_ctlfile", "_catalog", "_seals"] {
        let Ok(raw) = props.get(name) else {
            println!("## {name}: absent");
            continue;
        };
        println!("## {name}");
        if name == "_ctlfile" {
            walk(&oxzed::meta::deobfuscate_ctlfile(raw)?, 0);
        } else {
            walk(raw, 0);
        }
    }
    Ok(())
}
