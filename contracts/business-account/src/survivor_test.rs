extern crate std;

use super::{auth, check, lines, plan, setup, sign};
use soroban_sdk::testutils::Ledger;

#[test]
fn an_executed_line_marker_lives_thirty_days() {
    let s = setup(1, 1);
    s.e.ledger().with_mut(|l| {
        l.min_persistent_entry_ttl = 1;
        l.max_entry_ttl = 6_312_000;
    });
    let r = plan(&s, &lines(&s, 1), 0, s.e.ledger().sequence() + 100);
    let (a, c) = auth(&s, &r, sign(&s, &r.run, &[0]), &[0]);
    assert_eq!(check(&s, &a, &c), Ok(()));
    let ttls: std::vec::Vec<u32> = s
        .e
        .to_ledger_snapshot()
        .ledger_entries
        .iter()
        .filter(|(key, _)| std::format!("{key:?}").contains("StringM(Executed)"))
        .map(|(_, (_, live_until))| live_until.unwrap() - s.e.ledger().sequence())
        .collect();
    assert_eq!(ttls, std::vec![30 * 17_280]);
}
