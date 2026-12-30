//! The `archive_createdwith` field: what oxzed writes there, and how an
//! identifier reads.

use oxzed::create::{create_with, Input, Options};
use oxzed::meta::application_name;

fn written(name: &str, opts: &Options) -> Option<String> {
    let dir = std::env::temp_dir().join("oxzed-created-with");
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let path = dir.join(name);
    let inputs = [Input::new("n.txt", b"x\n".to_vec())];
    create_with(&path, "password", &inputs, opts).expect("creating");
    oxzed::read_metadata(&path)
        .expect("reading metadata")
        .extra
        .created_with
}

#[test]
fn the_field_is_left_out_by_default() {
    assert_eq!(written("default.zed", &Options::new("alice")), None);
}

#[test]
fn the_field_carries_the_text_asked_for() {
    let id = "{00000006-B030-3CA8-8868-36F59DEFD14D}";
    assert_eq!(
        written("id.zed", &Options::new("alice").created_with(id)).as_deref(),
        Some(id)
    );
    assert_eq!(
        written("empty.zed", &Options::new("alice").created_with("")).as_deref(),
        Some("")
    );
}

/// Each pair is what ZED! FREE 2026.3.6 showed on the "Created by" line of
/// its Properties window for an archive carrying that identifier, without
/// the "(Format v2)" that follows.
#[test]
fn identifiers_read_as_the_client_shows_them() {
    const E: &str = "8868-36F59DEFD14D";
    let seen = [
        ("00000014-A810-3CA8", "ZEDFREE 2025.1"),
        ("00000006-B030-3CA8", "ZEDFREE 2026.3"),
        ("00000188-1000-3CA8", "ZEDFREE 1.0.188"),
        ("00000018-A040-3CA8", "ZEDFREE 2024.4"),
        ("00000022-9040-3CA8", "ZEDFREE 2022.4"),
        ("00000000-8810-3CA8", "ZEDFREE 2021.1"),
        ("00000014-0000-3CA8", "ZEDFREE 0.0.14"),
        ("00000014-0800-3CA8", "ZEDFREE 0.128.14"),
        ("00000014-7000-3CA8", "ZEDFREE 7.0.14"),
        ("00000014-8000-3CA8", "ZEDFREE 2020.0"),
        ("00000014-A7F0-3CA8", "ZEDFREE 2024.127"),
        ("00000014-FFF0-3CA8", "ZEDFREE 2035.127"),
        ("12345678-1000-3CA8", "ZEDFREE 1.0.5678"),
        ("00000000-1000-3CA8", "ZEDFREE 1.0.0"),
        ("00000195-1000-2CA8", "ZEDPRO 1.0.195"),
        ("00000008-9810-7CA8", "ZED! 2023.1"),
        ("00002022-6000-8CA8", "ZEDMAIL 6.0.2022"),
        ("00004002-6020-4CA8", "ZONECENTRAL 6.2.4002"),
        ("00000010-A830-4CA8", "ZONECENTRAL 2025.3"),
        ("00000026-9040-4DA8", "CRYHOD 2022.4"),
        ("00000014-A810-5DA8", "CRYHOD TO GO 2025.1"),
        ("00000014-A810-5CA8", "ZED! LIMITED EDITION 2025.1"),
        ("00000014-A810-6CA8", "ZoneExpress! 2025.1"),
        ("00000014-A810-ECA8", "ORIZON 2025.1"),
        ("00000014-A810-FCA8", "ZONEPOINT 2025.1"),
        ("00000014-A810-5EA8", "ZedMail Reader Plugin for OWA 2025.1"),
        ("00000014-A812-3CA8", "ZEDFREE PRO 2025.1"),
        ("00000014-A815-3CA8", "ZEDFREE SERVER EDITION 2025.1"),
        ("00000014-A816-3CA8", "ZEDFREE GUEST 2025.1"),
        ("00000014-A81C-3CA8", "ZEDFREE TRIAL 2025.1"),
        ("00000014-A81F-3CA8", "ZEDFREE LIMITED EDITION 2025.1"),
        ("00000014-A812-7CA8", "ZED! PRO 2025.1"),
    ];
    for (id, name) in seen {
        let id = format!("{{{id}-{E}}}");
        assert_eq!(application_name(&id).as_deref(), Some(name), "{id}");
    }
    // The fourth group is not read, nor is the case of the digits.
    assert_eq!(
        application_name("{00000014-a810-3ca8-0000-36f59defd14d}").as_deref(),
        Some("ZEDFREE 2025.1")
    );
}

/// Texts for which the client left the line blank.
#[test]
fn other_texts_are_not_recognised() {
    for id in [
        "OxZed",
        "oxzed 1.0.0",
        "",
        "00000014-A810-3CA8-8868-36F59DEFD14D",
        "{4F585A45-4400-4D00-8000-0123456789AB}",
        "{00000014-A810-3CA8-8868-36F59DEFD14E}",
        "{00000014-A810-3CA9-8868-36F59DEFD14D}",
        "{00000014-A810-0CA8-8868-36F59DEFD14D}",
        "{00000014-A818-3CA8-8868-36F59DEFD14D}",
    ] {
        assert_eq!(application_name(id), None, "{id}");
    }
}
