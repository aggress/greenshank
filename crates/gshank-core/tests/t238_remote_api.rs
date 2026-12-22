//! The one named case the inline tables leave out: a query or fragment that itself holds
//! an `@` must never be read as userinfo, and http(s) queries and fragments are dropped
//! wholesale because they can carry a token.

use gshank_core::remote::{has_credentials, strip_credentials};

#[test]
fn a_query_or_fragment_holding_an_at_is_not_userinfo() {
    for (url, want) in [
        // the userinfo runs to the last @ before the ? or #, so the @ inside stays put
        ("https://u:tok@h/o?access_token=a@b", "https://h/o"),
        ("https://u:tok@h/o#f=a@b", "https://h/o"),
        // an http(s) query or fragment is always dropped: it can carry a token
        ("https://h/o?token=a@b", "https://h/o"),
        ("https://h/o#f", "https://h/o"),
        // not http(s): unchanged, even though the fragment holds @
        ("ssh://git@h/o?x=a@b", "ssh://git@h/o?x=a@b"),
    ] {
        assert_eq!(&strip_credentials(url), want, "strip_credentials({url:?})");
    }
    // has_credentials agrees: the query form is changed, the ssh form is not
    assert!(has_credentials("https://h/o?token=a@b"));
    assert!(!has_credentials("ssh://git@h/o?x=a@b"));
}
