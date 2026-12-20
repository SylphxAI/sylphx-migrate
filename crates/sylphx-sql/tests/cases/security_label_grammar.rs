//! SECURITY LABEL grammar and canonical SQL round-trip.

#[test]
fn provider_and_target_addresses_round_trip() {
    for sql in [
        r#"SECURITY LABEL FOR "Provider" ON TABLE public."Inventory" IS 'owner''s label'"#,
        "SECURITY LABEL FOR 'another' ON ROLE dispatcher IS NULL",
        "SECURITY LABEL ON TABLE label IS 'ordinary identifier'",
    ] {
        crate::roundtrip(sql);
    }
}
