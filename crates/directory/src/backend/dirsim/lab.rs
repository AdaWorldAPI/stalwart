/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

//! The LAB hydration population as Stalwart's recipient directory.
//!
//! The population comes from powershell-rs `scripts/lab_hydrate.py` (seed
//! 1977). Its LDIF export is copied unchanged into
//! `crates/directory/tests/fixtures/lab-hydration/`. It is a tiered-IAM,
//! Exchange-hybrid directory:
//!
//! - **People.** Every enabled person has a remote mailbox routed at
//!   `{alias}@galaxylab.mail.onmicrosoft.com`.
//! - **Accounts without mailboxes.** Admin (Tier 0/1/2) and service accounts
//!   were never mail-enabled.
//! - **Leavers.** Each leaver's mailbox was either converted to a shared
//!   mailbox (hidden from the address lists) or removed.
//! - **Mail lists.** `DG_All_<Dept>` are universal lists holding their
//!   department's people, and `DG_All_Staff` holds them.
//! - **Security groups.** Role, admin and resource groups have no address.
//!
//! [`DirSimDirectory::from_ldif`] serves the export, and every answer below
//! is checked against the export itself.

use super::DirSimDirectory;
use crate::Recipient;
use ogar_dir_core::Guid128;
use std::collections::BTreeSet;

const LDIF: &str = include_str!("../../../tests/fixtures/lab-hydration/lab.ldif");
const DOMAIN: Guid128 = Guid128([0x6C; 16]);
const DNS: &str = "galaxy.test";
const ROUTING: &str = "galaxylab.mail.onmicrosoft.com";

fn directory() -> DirSimDirectory {
    DirSimDirectory::from_ldif(LDIF, DOMAIN).unwrap()
}

/// The export's users: `(DN, sAMAccountName, msExchRemoteRecipientType)`.
fn users() -> Vec<(String, String, Option<String>)> {
    let text = |e: &ogar_ad::AdEntry, n: &str| {
        e.values(n)
            .first()
            .map(|v| String::from_utf8(v.to_vec()).unwrap())
    };
    ogar_ad::ldif::parse(LDIF)
        .unwrap()
        .iter()
        .filter(|e| e.values("objectClass").iter().any(|c| *c == b"user"))
        .map(|e| {
            (
                e.dn.to_lowercase(),
                text(e, "sAMAccountName").unwrap(),
                text(e, "msExchRemoteRecipientType"),
            )
        })
        .collect()
}

/// The people of `ou` (a DN suffix below the naming context, lower case):
/// the addresses a list over them must expand to.
fn addresses_under(ou: &str) -> BTreeSet<String> {
    let suffix = format!(",{ou},dc=galaxy,dc=test");
    users()
        .into_iter()
        .filter(|(dn, _, rrt)| dn.ends_with(&suffix) && rrt.as_deref() == Some("1"))
        .map(|(_, sam, _)| format!("{sam}@{DNS}"))
        .collect()
}

// Every person resolves to its own mailbox, at its primary address and at
// its routing address (an alias of the same account). Its groups are the
// addressed security groups whose SID it holds: exactly its department's team
// (`SG_Team_<Dept>`, mail-enabled). The LAB's role, resource and admin groups
// have no address, so Stalwart names none of them.
#[tokio::test]
async fn every_person_has_its_own_mailbox() {
    let dir = directory();
    let people: Vec<_> = users()
        .into_iter()
        .filter(|(_, _, rrt)| rrt.as_deref() == Some("1"))
        .collect();
    assert!(people.len() > 150, "{}", people.len());
    for (dn, sam, _) in people {
        let dept = dn.split(",ou=").nth(1).unwrap().replace(' ', "");
        let primary = format!("{sam}@{DNS}");
        let Recipient::Account(acct) = dir.recipient(&primary).await.unwrap() else {
            panic!("{primary}: expected an account");
        };
        assert_eq!(acct.email, primary);
        assert!(acct.email_aliases.is_empty());
        assert_eq!(
            acct.groups,
            Some(vec![format!("team-{dept}@{DNS}")]),
            "{sam}: its department's team, and no other group"
        );
        let routing = format!("{sam}@{ROUTING}");
        let Recipient::Account(via) = dir.recipient(&routing).await.unwrap() else {
            panic!("{routing}: expected an account");
        };
        assert_eq!(
            via.email, primary,
            "the routing address is the same mailbox"
        );
        assert_eq!(via.email_aliases, vec![routing]);
    }
}

// Admin and service accounts hold their UPN but have no mailbox; a removed
// leaver's address names nobody. Neither gets an account.
#[tokio::test]
async fn accounts_without_a_mailbox_get_none() {
    let dir = directory();
    let mut checked = 0;
    for (dn, sam, rrt) in users() {
        let privileged = dn.contains(",ou=admin,") || dn.contains(",ou=service accounts,");
        let removed = rrt.as_deref() == Some("8");
        if !(privileged || removed) {
            continue;
        }
        checked += 1;
        assert_eq!(
            dir.recipient(&format!("{sam}@{DNS}")).await.unwrap(),
            Recipient::Invalid,
            "{sam}"
        );
    }
    assert!(checked > 15, "{checked}");
}

// A leaver whose mailbox was converted to a shared mailbox still receives,
// though its account is disabled: Stalwart gets the mailbox. It holds no
// group any more (they were stripped and backed up to `info`).
#[tokio::test]
async fn a_converted_shared_mailbox_still_receives() {
    let dir = directory();
    let shared: Vec<_> = users()
        .into_iter()
        .filter(|(_, _, rrt)| rrt.as_deref() == Some("97"))
        .collect();
    assert!(!shared.is_empty());
    for (dn, sam, _) in shared {
        assert!(dn.contains(",ou=leavers,ou=people,"), "{dn}");
        let address = format!("{sam}@{DNS}");
        let Recipient::Account(acct) = dir.recipient(&address).await.unwrap() else {
            panic!("{address}: expected an account");
        };
        assert_eq!(acct.email, address);
        assert_eq!(acct.groups, Some(vec![]));
    }
}

// A department list expands to exactly that department's people (movers
// included, leavers not); DG_All_Staff expands through the department lists
// to every person.
#[tokio::test]
async fn the_mail_lists_expand_to_their_people() {
    let dir = directory();
    let departments = [
        ("Empire", "dg-all-empire"),
        ("Jedi Order", "dg-all-jediorder"),
        ("Outer Rim", "dg-all-outerrim"),
        ("Rebel Alliance", "dg-all-rebelalliance"),
        ("Republic", "dg-all-republic"),
        ("Resistance", "dg-all-resistance"),
        ("Separatists", "dg-all-separatists"),
    ];
    let mut everyone = BTreeSet::new();
    for (dept, list) in departments {
        let address = format!("{list}@{DNS}");
        let Recipient::List(l) = dir.recipient(&address).await.unwrap() else {
            panic!("{address}: expected a list");
        };
        assert_eq!(l.email, address);
        let members: BTreeSet<String> = l.members.into_iter().collect();
        let want = addresses_under(&format!("ou={},ou=people", dept.to_lowercase()));
        assert!(!want.is_empty());
        assert_eq!(members, want, "{list}");
        everyone.extend(want);
    }
    let Recipient::List(staff) = dir.recipient(&format!("dg-all-staff@{DNS}")).await.unwrap()
    else {
        panic!("expected a list");
    };
    let members: BTreeSet<String> = staff.members.iter().cloned().collect();
    assert_eq!(members.len(), staff.members.len(), "each person once");
    assert_eq!(members, everyone);
}

// A security group is not a list: the LAB's role, resource and admin groups
// have no address, so nothing resolves to them.
#[tokio::test]
async fn security_groups_have_no_address() {
    let dir = directory();
    for name in [
        "gg-role-empire-member",
        "gg_role_empire_member",
        "dl_res_fleet-ops_rw",
        "gg_t0_admins",
    ] {
        assert_eq!(
            dir.recipient(&format!("{name}@{DNS}")).await.unwrap(),
            Recipient::Invalid,
            "{name}"
        );
    }
}

// An export with a `member` that names no entry of the export is refused at
// construction, never served with the membership dropped.
#[test]
fn an_export_with_an_unresolved_member_is_refused() {
    let broken = LDIF.replacen(
        "member: CN=DG_All_Empire,OU=Distribution,OU=Groups,DC=galaxy,DC=test",
        "member: CN=DG_All_Empire,OU=Distribution,OU=Groups,DC=galaxy,DC=test\n\
         member: CN=S-1-5-21-1-2-3-1105,CN=ForeignSecurityPrincipals,DC=galaxy,DC=test",
        1,
    );
    assert_ne!(broken, LDIF);
    let Err(err) = DirSimDirectory::from_ldif(&broken, DOMAIN) else {
        panic!("an unresolved member must be refused");
    };
    assert!(err.contains("ForeignSecurityPrincipals"), "{err}");
}

// Not LDIF at all: refused, with the reason.
#[test]
fn a_malformed_export_is_refused() {
    assert!(DirSimDirectory::from_ldif("this is not ldif", DOMAIN).is_err());
}

// A team is a mail-enabled security group: its address resolves as a list of
// exactly that department's people (movers included, leavers not), and it is
// the group those people's accounts carry.
#[tokio::test]
async fn a_team_address_is_its_departments_list() {
    let dir = directory();
    for dept in [
        "empire",
        "jedi order",
        "outer rim",
        "rebel alliance",
        "republic",
        "resistance",
        "separatists",
    ] {
        let address = format!("team-{}@{DNS}", dept.replace(' ', ""));
        let Recipient::List(l) = dir.recipient(&address).await.unwrap() else {
            panic!("{address}: expected a list");
        };
        let members: BTreeSet<String> = l.members.into_iter().collect();
        assert_eq!(
            members,
            addresses_under(&format!("ou={dept},ou=people")),
            "{address}"
        );
    }
}
