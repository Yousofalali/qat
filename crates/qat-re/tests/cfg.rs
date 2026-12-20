use qat_re::{CallGraph, Cfg};

const LABELED: &str = r#"function sub_1000() {
    goto L_1000;
L_1000:
    if (rcx == 0) goto L_1020;
    v1 = foo(rcx);
    goto L_1030;
L_1020:
    v2 = bar(v1, baz(2));
L_1030:
    return v2;
}"#;

const STRUCTURED: &str = r#"uint64_t adjust_sample(uint32_t rcx, uint32_t rdx) {
    switch (rcx & 7) {
    case 0:
        return rdx | 0x52;
    case 4:
        return rdx ^ 0x2914;
    default:
        return rdx + 0x5b;
    }
}"#;

#[test]
fn parses_labels_gotos_fallthrough_and_entry() {
    let cfg = Cfg::from_pseudocode(LABELED, Some("0x1000"));
    assert_eq!(cfg.entry.as_deref(), Some("L_1000"));
    assert_eq!(cfg.blocks.len(), 3);
    let labels: Vec<&str> = cfg
        .blocks
        .iter()
        .map(|block| block.label.as_str())
        .collect();
    assert_eq!(labels, vec!["L_1000", "L_1020", "L_1030"]);
    assert_eq!(cfg.blocks[0].id, 0);
    assert_eq!(cfg.blocks[0].address.as_deref(), Some("0x1000"));
    assert_eq!(cfg.blocks[1].address.as_deref(), Some("0x1020"));
    assert_eq!(cfg.blocks[2].address.as_deref(), Some("0x1030"));

    let block = cfg.block("L_1000").expect("L_1000");
    assert_eq!(block.successors, vec!["L_1020", "L_1030"]);
    assert!(block.text.contains("v1 = foo(rcx);"));
    assert!(!block.text.contains("L_1000:"));

    let conditional_arm = cfg.block("L_1020").expect("L_1020");
    assert_eq!(conditional_arm.successors, vec!["L_1030"]);
    assert!(conditional_arm.text.contains("bar(v1, baz(2))"));

    let terminal = cfg.block("L_1030").expect("L_1030");
    assert!(terminal.successors.is_empty());
    assert_eq!(terminal.text, "return v2;");
    assert_eq!(
        cfg.successors_of("L_1000").to_vec(),
        vec!["L_1020".to_string(), "L_1030".to_string()]
    );
}

#[test]
fn parses_inferred_indirect_destinations() {
    let pseudo = r#"function sub_2000() {
    goto L_2000;
L_2000:
    jump_indirect(v1); /* inferred destinations: L_2010, L_2020 */
    return;
L_2010:
    v2 = qux();
    goto L_2000;
L_2020:
    return 0;
}"#;
    let cfg = Cfg::from_pseudocode(pseudo, Some("0x2000"));
    assert_eq!(cfg.entry.as_deref(), Some("L_2000"));
    let head = cfg.block("L_2000").expect("head");
    assert_eq!(head.successors, vec!["L_2010", "L_2020"]);
    let loop_body = cfg.block("L_2010").expect("loop body");
    assert_eq!(loop_body.successors, vec!["L_2000"]);
    assert!(cfg.block("L_2020").expect("exit").successors.is_empty());
}

#[test]
fn structured_pseudocode_becomes_one_entry_block() {
    let cfg = Cfg::from_pseudocode(STRUCTURED, Some("0x180001000"));
    assert_eq!(cfg.entry.as_deref(), Some("entry"));
    assert_eq!(cfg.blocks.len(), 1);
    let block = &cfg.blocks[0];
    assert_eq!(block.id, 0);
    assert_eq!(block.label, "entry");
    assert_eq!(block.address.as_deref(), Some("0x180001000"));
    assert_eq!(block.text, STRUCTURED.trim());
    assert!(block.successors.is_empty());

    let empty = Cfg::from_pseudocode("   \n", None);
    assert!(empty.is_empty());
    assert!(empty.entry.is_none());
}

#[test]
fn extracts_named_nested_and_generic_calls() {
    let pseudo = r#"uint64_t keep6(uint64_t rcx) {
    take(&local_38) /* arguments inferred */;
    sink(rdi + 1) /* arguments inferred */;
    v = wrapper(alpha(1), beta(2));
    if (v) call(0x1100);
    call(v3);
    v = __result_xmm0();
    // fake_comment_call();
    const char *s = "string_call()";
    return v;
}"#;
    let graph = CallGraph::from_pseudocode(pseudo, "keep6");
    assert_eq!(
        graph.nodes,
        vec![
            "keep6",
            "take",
            "sink",
            "wrapper",
            "alpha",
            "beta",
            "sub_1100",
            "indirect(v3)"
        ]
    );
    assert!(graph.callees_of("keep6").contains(&"take"));
    assert!(graph.callees_of("keep6").contains(&"wrapper"));
    assert_eq!(graph.callers_of("take"), vec!["keep6"]);
    assert!(!graph.nodes.iter().any(|node| node == "if"));
    assert!(!graph.nodes.iter().any(|node| node == "fake_comment_call"));
    assert!(!graph.nodes.iter().any(|node| node == "string_call"));
    assert!(!graph.nodes.iter().any(|node| node == "__result_xmm0"));
    let inferred: Vec<&str> = graph
        .edges
        .iter()
        .filter(|edge| edge.inferred)
        .map(|edge| edge.callee.as_str())
        .collect();
    assert_eq!(inferred, vec!["sub_1100", "indirect(v3)"]);
}

#[test]
fn labeled_pseudocode_yields_calls_without_control_keywords() {
    let graph = CallGraph::from_pseudocode(LABELED, "sub_1000");
    let callees = graph.callees_of("sub_1000");
    assert_eq!(callees, vec!["foo", "bar", "baz"]);
    assert!(graph.edges.iter().all(|edge| !edge.inferred));
    assert!(!graph.nodes.iter().any(|node| node == "if"));
    assert!(!graph.nodes.iter().any(|node| node == "goto"));
    assert_eq!(graph.nodes[0], "sub_1000");
}

#[test]
fn empty_pseudocode_yields_empty_graphs() {
    let graph = CallGraph::from_pseudocode("", "main");
    assert!(graph.is_empty());
    assert!(graph.nodes.is_empty());
    assert!(graph.edges.is_empty());

    let graph = CallGraph::from_pseudocode("uint64_t f(void) { return 1; }", "f");
    assert_eq!(graph.nodes, vec!["f"]);
    assert!(graph.edges.is_empty());
}
