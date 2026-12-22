# Third-party notices

Greenshank's binaries are built from this repository's code and from the Rust crates
listed, with their licence texts, in [CRATE_NOTICES.md](CRATE_NOTICES.md). The SQLite
library is compiled in through the `libsqlite3-sys` crate's `bundled` feature; SQLite is
in the public domain.

The web page's CSS, JavaScript and icon (`crates/gshank-server/assets/`) are Greenshank's
own and carry its licence. No fonts, scripts or styles from elsewhere are bundled. A
theme folder named in `server.toml` (`[web] theme_dir`) can replace the look at run time;
whatever you put there keeps its own licence.
