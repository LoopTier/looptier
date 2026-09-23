//! The grid gives the same result for every cut of the input, and no
//! input makes it panic.

mod streams;

use std::time::{Duration, Instant};

use lptr_grid::PaneGrid;
use lptr_grid::testing::replay;

/// The state, the scrollback, and the replies after `chunks`.
fn run<'a>(
    stream: &streams::Stream,
    chunks: impl Iterator<Item = &'a [u8]>,
) -> (lptr_grid::testing::State, Vec<Vec<u8>>, Vec<u8>) {
    let mut grid = PaneGrid::new(stream.cols, stream.rows, 1000);
    let mut replies = Vec::new();
    for chunk in chunks {
        replies.extend_from_slice(grid.feed(chunk).as_bytes());
    }
    (grid.state(), grid.scrollback(0, usize::MAX), replies)
}

#[test]
fn chunk_boundaries() {
    for stream in streams::all() {
        let bytes = &stream.bytes;
        let whole = run(&stream, std::iter::once(bytes.as_slice()));
        let single = run(&stream, bytes.chunks(1));
        assert_eq!(whole, single, "{}: one byte at a time", stream.name);
        for cut in 0..=bytes.len() {
            let (head, tail) = bytes.split_at(cut);
            let split = run(&stream, [head, tail].into_iter());
            if split != whole {
                let difference = whole.0.difference(&split.0);
                panic!("{} cut at {cut}: {difference:?}", stream.name);
            }
        }
    }
}

/// A small xorshift generator. The tests need no random crate.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap_or(1)).unwrap_or(0)
    }
}

/// Makes a random chunk. The alphabet leans on escape-sequence bytes, so
/// the parser reaches its rare states.
fn chunk(rng: &mut Rng, len: usize) -> Vec<u8> {
    const PIECES: [&[u8]; 24] = [
        b"\x1b[",
        b"\x1b]",
        b"\x1bP",
        b"\x1b_",
        b"\x1bk",
        b"\x1b\\",
        b"\x07",
        b"\x18",
        b";",
        b":",
        b"?",
        b"$",
        b" ",
        b">",
        b"\r\n",
        b"\x08",
        b"\t",
        "中".as_bytes(),
        "\u{301}".as_bytes(),
        "\u{1F1FA}".as_bytes(),
        b"\xe2",
        b"\x9b",
        b"\x7f",
        b"\x1b(0",
    ];
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        match rng.below(4) {
            0 => out.push(u8::try_from(rng.next() & 0xff).unwrap_or(0)),
            1 => out.push(b"0123456789"[rng.below(10)]),
            2 => {
                let finals = b"@ABCDEFGHJKLMPSTXZbcdfghlmnqrstu";
                out.push(finals[rng.below(finals.len())]);
            }
            _ => out.extend_from_slice(PIECES[rng.below(PIECES.len())]),
        }
    }
    out
}

#[test]
fn random_bytes_never_panic() {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..400 {
        if Instant::now() > deadline {
            break;
        }
        let cols = u16::try_from(1 + rng.below(90)).unwrap_or(1);
        let rows = u16::try_from(1 + rng.below(40)).unwrap_or(1);
        let mut grid = PaneGrid::new(cols, rows, rng.below(200));
        for step in 0..40 {
            let len = 1 + rng.below(400);
            let bytes = chunk(&mut rng, len);
            grid.feed(&bytes);
            if step % 10 == 9 {
                let cols = u16::try_from(1 + rng.below(90)).unwrap_or(1);
                let rows = u16::try_from(1 + rng.below(40)).unwrap_or(1);
                grid.resize(cols, rows);
            }
        }
        // The snapshot of any state must feed into a new grid, and the
        // scrollback must read.
        let client = replay(&grid, 0);
        let _ = client.snapshot();
        let _ = grid.scrollback(0, usize::MAX);
        assert!(grid.memory_bytes() > 0, "round {round}");
    }
}
