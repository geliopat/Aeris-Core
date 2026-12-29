//! Integration smoke for the 11-1a config→routing adapter: the module
//! is reachable through the crate's public surface and maps a minimal
//! routing document end to end (the deep coverage rides the module
//! tests — `src/assembly.rs`).

use aeris_config::{ConfigDocument, UserRule, UserRules};
use aeris_core::assembly::{DeferredField, assemble};

#[test]
fn public_path_assembles_a_minimal_routing_document() {
    let doc = ConfigDocument::parse(
        "proxies:\n  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}\n\
         proxy-groups:\n  - {name: Final, type: select, proxies: [node-a], dialer-proxy: node-a}\n\
         rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example\n\
         rules:\n  - RULE-SET,myset,Final\n"
            .to_owned(),
    )
    .expect("fixture document parses");
    let user = UserRules::from_entries(vec![
        UserRule::new("DOMAIN,user.example,DIRECT".to_owned(), true).expect("fixture user rule"),
    ])
    .expect("fixture user rules");
    let routing = assemble(&doc, Some(&user)).expect("assembles");
    // The user rule leads the chain; the document RULE-SET follows and
    // resolves through the compiled inline provider.
    assert_eq!(routing.chain().len(), 2);
    // The group compiles; its dialer-proxy field is stored for the
    // runtime slice (11-4) and reported without values.
    assert!(routing.groups().get("Final").is_some());
    assert_eq!(routing.deferred_group_fields().len(), 1);
    assert_eq!(
        routing.deferred_group_fields()[0].field,
        DeferredField::DialerProxy
    );
}
