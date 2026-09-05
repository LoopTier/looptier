//! SAS emoji verification: derivation, decoy generation, and card shuffle.
//!
//! The emoji table is the Matrix SAS table (64 entries, Apache-2.0).
//! [`triple_from_material`] maps the 32 bytes of the TLS exporter to three
//! indices. Both ends of one handshake export the same bytes, and no observer
//! can compute them.

use rand::Rng;

/// The number of emoji in the SAS table.
pub const EMOJI_COUNT: usize = 64;

/// The number of symbols in a verification triple.
pub const TRIPLE_LEN: usize = 3;

/// The number of verification cards (1 true + 2 decoys).
pub const CARD_COUNT: usize = 3;

/// One entry in the SAS emoji table.
#[derive(Debug, Clone)]
pub struct EmojiEntry {
    /// The emoji character.
    pub emoji: &'static str,
    /// The English name (message catalog key).
    pub name: &'static str,
}

/// The 64-entry SAS emoji table, vendored from the Matrix specification.
///
/// Each index maps to an emoji and its English name. The table is part of
/// protocol v1 and must not change.
pub static EMOJI_TABLE: [EmojiEntry; EMOJI_COUNT] = [
    EmojiEntry {
        emoji: "\u{1F436}",
        name: "dog",
    },
    EmojiEntry {
        emoji: "\u{1F431}",
        name: "cat",
    },
    EmojiEntry {
        emoji: "\u{1F981}",
        name: "lion",
    },
    EmojiEntry {
        emoji: "\u{1F40E}",
        name: "horse",
    },
    EmojiEntry {
        emoji: "\u{1F984}",
        name: "unicorn",
    },
    EmojiEntry {
        emoji: "\u{1F437}",
        name: "pig",
    },
    EmojiEntry {
        emoji: "\u{1F418}",
        name: "elephant",
    },
    EmojiEntry {
        emoji: "\u{1F430}",
        name: "rabbit",
    },
    EmojiEntry {
        emoji: "\u{1F43C}",
        name: "panda",
    },
    EmojiEntry {
        emoji: "\u{1F413}",
        name: "rooster",
    },
    EmojiEntry {
        emoji: "\u{1F427}",
        name: "penguin",
    },
    EmojiEntry {
        emoji: "\u{1F422}",
        name: "turtle",
    },
    EmojiEntry {
        emoji: "\u{1F41F}",
        name: "fish",
    },
    EmojiEntry {
        emoji: "\u{1F419}",
        name: "octopus",
    },
    EmojiEntry {
        emoji: "\u{1F98B}",
        name: "butterfly",
    },
    EmojiEntry {
        emoji: "\u{1F337}",
        name: "flower",
    },
    EmojiEntry {
        emoji: "\u{1F333}",
        name: "tree",
    },
    EmojiEntry {
        emoji: "\u{1F335}",
        name: "cactus",
    },
    EmojiEntry {
        emoji: "\u{1F344}",
        name: "mushroom",
    },
    EmojiEntry {
        emoji: "\u{1F30F}",
        name: "globe",
    },
    EmojiEntry {
        emoji: "\u{1F319}",
        name: "moon",
    },
    EmojiEntry {
        emoji: "\u{2601}\u{FE0F}",
        name: "cloud",
    },
    EmojiEntry {
        emoji: "\u{1F525}",
        name: "fire",
    },
    EmojiEntry {
        emoji: "\u{1F34C}",
        name: "banana",
    },
    EmojiEntry {
        emoji: "\u{1F34E}",
        name: "apple",
    },
    EmojiEntry {
        emoji: "\u{1F353}",
        name: "strawberry",
    },
    EmojiEntry {
        emoji: "\u{1F33D}",
        name: "corn",
    },
    EmojiEntry {
        emoji: "\u{1F355}",
        name: "pizza",
    },
    EmojiEntry {
        emoji: "\u{1F382}",
        name: "cake",
    },
    EmojiEntry {
        emoji: "\u{2764}\u{FE0F}",
        name: "heart",
    },
    EmojiEntry {
        emoji: "\u{1F600}",
        name: "smiley",
    },
    EmojiEntry {
        emoji: "\u{1F916}",
        name: "robot",
    },
    EmojiEntry {
        emoji: "\u{1F3A9}",
        name: "hat",
    },
    EmojiEntry {
        emoji: "\u{1F453}",
        name: "glasses",
    },
    EmojiEntry {
        emoji: "\u{1F527}",
        name: "spanner",
    },
    EmojiEntry {
        emoji: "\u{1F385}",
        name: "santa",
    },
    EmojiEntry {
        emoji: "\u{1F44D}",
        name: "thumbs up",
    },
    EmojiEntry {
        emoji: "\u{2602}\u{FE0F}",
        name: "umbrella",
    },
    EmojiEntry {
        emoji: "\u{231B}",
        name: "hourglass",
    },
    EmojiEntry {
        emoji: "\u{23F0}",
        name: "clock",
    },
    EmojiEntry {
        emoji: "\u{1F381}",
        name: "gift",
    },
    EmojiEntry {
        emoji: "\u{1F4A1}",
        name: "light bulb",
    },
    EmojiEntry {
        emoji: "\u{1F4D5}",
        name: "book",
    },
    EmojiEntry {
        emoji: "\u{270F}\u{FE0F}",
        name: "pencil",
    },
    EmojiEntry {
        emoji: "\u{1F4CE}",
        name: "paperclip",
    },
    EmojiEntry {
        emoji: "\u{2702}\u{FE0F}",
        name: "scissors",
    },
    EmojiEntry {
        emoji: "\u{1F512}",
        name: "lock",
    },
    EmojiEntry {
        emoji: "\u{1F511}",
        name: "key",
    },
    EmojiEntry {
        emoji: "\u{1F528}",
        name: "hammer",
    },
    EmojiEntry {
        emoji: "\u{260E}\u{FE0F}",
        name: "telephone",
    },
    EmojiEntry {
        emoji: "\u{1F3C1}",
        name: "flag",
    },
    EmojiEntry {
        emoji: "\u{1F682}",
        name: "train",
    },
    EmojiEntry {
        emoji: "\u{1F6B2}",
        name: "bicycle",
    },
    EmojiEntry {
        emoji: "\u{2708}\u{FE0F}",
        name: "aeroplane",
    },
    EmojiEntry {
        emoji: "\u{1F680}",
        name: "rocket",
    },
    EmojiEntry {
        emoji: "\u{1F3C6}",
        name: "trophy",
    },
    EmojiEntry {
        emoji: "\u{26BD}",
        name: "ball",
    },
    EmojiEntry {
        emoji: "\u{1F3B8}",
        name: "guitar",
    },
    EmojiEntry {
        emoji: "\u{1F3BA}",
        name: "trumpet",
    },
    EmojiEntry {
        emoji: "\u{1F514}",
        name: "bell",
    },
    EmojiEntry {
        emoji: "\u{2693}",
        name: "anchor",
    },
    EmojiEntry {
        emoji: "\u{1F3A7}",
        name: "headphones",
    },
    EmojiEntry {
        emoji: "\u{1F4C1}",
        name: "folder",
    },
    EmojiEntry {
        emoji: "\u{1F4CC}",
        name: "pin",
    },
];

/// Map the 32 exporter bytes of a TLS session to the three SAS indices.
///
/// The first three bytes, each AND `0x3F`, are the indices in [0, 63].
/// Because 256 / 64 = 4 exactly, the mapping has no bias. Both ends of one
/// TLS 1.3 handshake export the same 32 bytes. No observer can compute those
/// bytes. So both ends reach the same triple.
pub fn triple_from_material(sas_material: &[u8; 32]) -> [u8; TRIPLE_LEN] {
    let mut triple = [0u8; TRIPLE_LEN];
    for (index, byte) in triple.iter_mut().zip(sas_material.iter()) {
        *index = *byte & 0x3F;
    }
    triple
}

/// Generate two decoy triples that are distinct from the true triple and
/// from each other.
///
/// Each decoy is three random indices in [0, 63]. The CSPRNG source is
/// [`rand::rng()`] (thread-local CSPRNG).
pub fn generate_decoys(true_triple: &[u8; TRIPLE_LEN]) -> [[u8; TRIPLE_LEN]; 2] {
    let mut rng = rand::rng();
    let mut decoys = [[0u8; TRIPLE_LEN]; 2];
    loop {
        for byte in &mut decoys[0] {
            *byte = rng.random_range(0..EMOJI_COUNT as u8);
        }
        if decoys[0] != *true_triple {
            break;
        }
    }
    loop {
        for byte in &mut decoys[1] {
            *byte = rng.random_range(0..EMOJI_COUNT as u8);
        }
        if decoys[1] != *true_triple && decoys[1] != decoys[0] {
            break;
        }
    }
    decoys
}

/// Build the three verification cards in shuffled order.
///
/// Returns `(cards, true_index)` where `cards` is an array of three triples
/// and `true_index` is the position (0, 1, or 2) of the true triple.
/// The shuffle uses the CSPRNG.
pub fn build_cards(true_triple: [u8; TRIPLE_LEN]) -> ([[u8; TRIPLE_LEN]; CARD_COUNT], usize) {
    let decoys = generate_decoys(&true_triple);
    let mut cards = [true_triple, decoys[0], decoys[1]];

    // Fisher-Yates shuffle with CSPRNG.
    let mut rng = rand::rng();
    for i in (1..CARD_COUNT).rev() {
        let j = rng.random_range(0..=i);
        cards.swap(i, j);
    }

    // Find the true card position.
    let true_index = cards
        .iter()
        .position(|c| *c == true_triple)
        .expect("true triple must be in the cards");

    (cards, true_index)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed 32-byte exporter output gives the frozen triple.
    ///
    /// The expected value comes from the mask by hand:
    /// `0x9A & 0x3F = 0x1A = 26`, `0x4F & 0x3F = 0x0F = 15`, and
    /// `0xC3 & 0x3F = 0x03 = 3`.
    #[test]
    fn triple_from_material() {
        let mut material = [0x5Au8; 32];
        material[0] = 0x9A;
        material[1] = 0x4F;
        material[2] = 0xC3;

        let triple = super::triple_from_material(&material);
        assert_eq!(triple, [26, 15, 3], "the mask must give the frozen triple");
        for &index in &triple {
            assert!((index as usize) < EMOJI_COUNT, "index {index} out of range");
        }

        // Only the first three bytes decide the triple.
        let mut tail_changed = material;
        tail_changed[3] = 0xFF;
        assert_eq!(
            super::triple_from_material(&tail_changed),
            triple,
            "a later byte must not change the triple"
        );

        // A change in the first three bytes changes the triple.
        let mut head_changed = material;
        head_changed[1] ^= 0x01;
        assert_ne!(
            super::triple_from_material(&head_changed),
            triple,
            "a changed head byte must change the triple"
        );
    }

    /// All 256 possible byte values AND 0x3F produce only values in [0, 63],
    /// and every bin has exactly 4 pre-images (no bias).
    #[test]
    fn no_bias_in_masking() {
        let mut bins = [0u32; EMOJI_COUNT];
        for b in 0u16..=255 {
            let idx = (b as u8) & 0x3F;
            assert!((idx as usize) < EMOJI_COUNT);
            bins[idx as usize] += 1;
        }
        for (i, &count) in bins.iter().enumerate() {
            assert_eq!(
                count, 4,
                "bin {i} has {count} pre-images, expected 4 (no bias)"
            );
        }
    }

    /// Decoys are distinct from the true triple and from each other.
    /// Uses a seeded RNG and runs enough iterations to make a collision
    /// near-impossible (1/262144 per iteration, 10000 iterations).
    #[test]
    fn decoy_distinctness() {
        let true_triple = [0u8, 1, 2];
        for _ in 0..10_000 {
            let decoys = generate_decoys(&true_triple);
            assert_ne!(
                decoys[0], true_triple,
                "decoy 0 must differ from the true triple"
            );
            assert_ne!(
                decoys[1], true_triple,
                "decoy 1 must differ from the true triple"
            );
            assert_ne!(decoys[0], decoys[1], "decoys must differ from each other");
        }
        // Verify all 64^3 indices are in range.
        for _ in 0..100 {
            let decoys = generate_decoys(&true_triple);
            for card in &decoys {
                for &idx in card {
                    assert!(
                        (idx as usize) < EMOJI_COUNT,
                        "decoy index {idx} out of range"
                    );
                }
            }
        }
    }

    /// The emoji table has exactly 64 entries.
    #[test]
    fn emoji_table_count() {
        assert_eq!(EMOJI_TABLE.len(), EMOJI_COUNT);
    }

    /// build_cards returns all three triples with the true one at true_index.
    #[test]
    fn build_cards_contains_true() {
        let true_triple = [10u8, 20, 30];
        let (cards, true_index) = build_cards(true_triple);
        assert_eq!(cards[true_index], true_triple);
        // All three cards must be distinct.
        assert_ne!(cards[0], cards[1]);
        assert_ne!(cards[0], cards[2]);
        assert_ne!(cards[1], cards[2]);
    }

    /// Repeated symbols in a triple are valid (not de-duplicated).
    ///
    /// The mask takes the first three bytes as they are. Two equal bytes
    /// give two equal symbols.
    #[test]
    fn repeated_symbols_valid() {
        let mut material = [0x11u8; 32];
        material[0] = 0x45;
        material[1] = 0x85;
        material[2] = 0x07;
        let triple = super::triple_from_material(&material);
        assert_eq!(
            triple,
            [5, 5, 7],
            "the mask must keep a repeated symbol in place"
        );
    }

    /// Decoys are distinct and the true card position is roughly uniform.
    #[test]
    fn decoys_distinct_and_shuffled() {
        let true_triple: [u8; TRIPLE_LEN] = [10, 20, 30];
        let mut slot_counts = [0u32; CARD_COUNT];

        for _ in 0..1000 {
            let (cards, true_index) = build_cards(true_triple);
            assert_eq!(
                cards[true_index], true_triple,
                "the true card must sit at the reported index"
            );
            // All three cards must be distinct.
            assert_ne!(cards[0], cards[1], "card 0 and 1 must differ");
            assert_ne!(cards[0], cards[2], "card 0 and 2 must differ");
            assert_ne!(cards[1], cards[2], "card 1 and 2 must differ");
            // No decoy equals the true card (already implied by distinct,
            // but state it for clarity).
            for (i, card) in cards.iter().enumerate() {
                if i != true_index {
                    assert_ne!(
                        *card, true_triple,
                        "decoy at position {i} must differ from the true card"
                    );
                }
            }
            slot_counts[true_index] += 1;
        }

        // Each slot must receive a roughly uniform share. With 1000
        // trials and 3 slots, the expected count is ~333. Bounds
        // 250..=420 give wide margin against flakes.
        for (slot, &count) in slot_counts.iter().enumerate() {
            assert!(
                (250..=420).contains(&count),
                "slot {slot} got {count} of 1000; expected 250..=420"
            );
        }
    }

    /// The compiled emoji table must match the vendored JSON file
    /// entry-for-entry and the file must match its pinned hash.
    #[test]
    fn table_matches_pin() {
        use sha2::{Digest, Sha256};

        let json_bytes = include_bytes!("../data/sas-emoji.json");

        // Check the SHA-256 against the pinned hash in SOURCE.md.
        let digest = Sha256::digest(json_bytes);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let expected_hash = "2b4defb276d61f11cb9cbfb0ba326b96a8dbd9e768e6bc53fa0f565cd598e887";
        assert_eq!(hex, expected_hash, "JSON file hash must match the pin");

        // Parse the JSON and verify structure.
        let entries: Vec<serde_json::Value> =
            serde_json::from_slice(json_bytes).expect("JSON must parse");
        assert_eq!(entries.len(), EMOJI_COUNT, "JSON must have 64 entries");

        // Verify the compiled table matches the JSON entry-for-entry.
        let mut seen_emoji = std::collections::HashSet::new();
        for (i, entry) in entries.iter().enumerate() {
            let desc = entry["description"]
                .as_str()
                .expect("entry must have a description");
            let emoji = entry["emoji"].as_str().expect("entry must have an emoji");

            // All emoji characters must be distinct.
            assert!(
                seen_emoji.insert(emoji.to_string()),
                "duplicate emoji at index {i}: {emoji}"
            );

            // The compiled table name is the lowercased description.
            assert_eq!(
                EMOJI_TABLE[i].name,
                desc.to_lowercase(),
                "table name must match JSON description at index {i}"
            );
            assert_eq!(
                EMOJI_TABLE[i].emoji, emoji,
                "table emoji must match JSON emoji at index {i}"
            );
        }
    }
}
