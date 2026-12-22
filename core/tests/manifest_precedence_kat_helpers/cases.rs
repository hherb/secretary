//! The corpus TABLE: which map a repeat is planted in, what its second
//! copy is, and which rule `docs/vault-format.md` §4.2 requires a
//! conformant reader to report.
//!
//! Every row plants a REPEATED map key. What varies is the second copy's
//! content, and that is the whole point: §4.2's precedence paragraph
//! fixes what a reader reports when a body breaks more than one rule at
//! once, and each shape below breaks a different second rule alongside
//! the repeat.

/// The map a repeat is planted in.
///
/// FIVE distinct parsers cover these levels on the Rust side, not six:
/// `parse_manifest_map` (serving both [`Level::Top`] and
/// [`Level::TopVersion`]), `parse_kdf_params`, `parse_vector_clock_entry`
/// (serving the top-level array AND each block's summary -- one function,
/// two positions), and the block and trash entry parsers. Python has
/// fewer still, since `_decode_strict_entry_map` serves `kdf_params` and
/// both vector-clock shapes. So do not describe this as "one parser per
/// level" on either side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// The top-level manifest map, repeating `vault_uuid`.
    Top,
    /// The top-level manifest map, repeating `manifest_version`.
    ///
    /// The same parser as [`Level::Top`], and a separate level only
    /// because [`PlantedShape::BadVersion`] needs a key carrying a version
    /// check. See that shape for why the corpus owes this one a row.
    TopVersion,
    /// The `kdf_params` map.
    KdfParams,
    /// `vector_clock[0]`.
    VectorClock,
    /// `blocks[1]`.
    Block,
    /// `trash[0]`.
    Trash,
    /// `blocks[1].vector_clock_summary[1]` -- the deepest map in the body.
    BlockSummary,
}

impl Level {
    pub const ALL: [Level; 7] = [
        Level::Top,
        Level::TopVersion,
        Level::KdfParams,
        Level::VectorClock,
        Level::Block,
        Level::Trash,
        Level::BlockSummary,
    ];

    /// The label fragment naming this map.
    pub fn label(self) -> &'static str {
        match self {
            Level::Top => "top",
            Level::TopVersion => "top_version",
            Level::KdfParams => "kdf_params",
            Level::VectorClock => "vector_clock",
            Level::Block => "block",
            Level::Trash => "trash",
            Level::BlockSummary => "block_summary",
        }
    }

    /// The key this level repeats.
    ///
    /// Each is §4.2-REQUIRED in its own map and has a declared type a
    /// text string violates, so [`PlantedShape::WrongType`]'s second copy is
    /// genuinely malformed for it rather than merely unusual.
    pub fn key(self) -> &'static str {
        match self {
            Level::Top => "vault_uuid",
            Level::TopVersion => "manifest_version",
            Level::KdfParams => "iterations",
            Level::VectorClock | Level::BlockSummary => "counter",
            Level::Block | Level::Trash => "block_uuid",
        }
    }

    /// The map name `conformance.py` reports for a repeat found here.
    ///
    /// These are the clean-room reader's own spellings. Six maps, seven
    /// levels: [`Level::Top`] and [`Level::TopVersion`] necessarily share
    /// one, being the same map. What is unique per level is the PAIR
    /// `(map_label, key)`, and that is what
    /// `every_level_is_identified_by_its_map_and_key` pins -- neither
    /// column identifies a level on its own, which is exactly why the
    /// corpus needs both. `map_label` tells `block` from `trash` and
    /// `vector_clock` from `block_summary`, where the repeated key is
    /// shared; `key` tells the two top-level rows apart, where the map is.
    ///
    /// The two `entry` spellings are not a naming inconsistency: Python
    /// routes the block and trash maps through `_decode_manifest_entry_map`
    /// and the rest through `_decode_strict_entry_map`, and the labels
    /// follow the parser rather than the field.
    pub fn map_label(self) -> &'static str {
        match self {
            Level::Top | Level::TopVersion => "manifest",
            Level::KdfParams => "kdf_params",
            Level::VectorClock => "vector_clock",
            Level::Block => "blocks entry",
            Level::Trash => "trash entry",
            Level::BlockSummary => "vector_clock_summary",
        }
    }

    /// Which element of its enclosing array a nested level sits in, or
    /// `None` for the two levels that are not inside an array.
    ///
    /// **BOTH ENDS are planted, and that is #608's review lesson in
    /// full.** Planting every nested repeat in element 1 catches a reader
    /// scoped to element 0 and leaves its mirror image -- a reader that
    /// SKIPS element 0, the `for block in blocks.iter().skip(1)` shape
    /// #608 actually measured -- fully conformant. Planting every repeat
    /// in element 0 has the same defect in the other direction. So
    /// `vector_clock` and `trash` plant at 0 while `blocks` and its
    /// nested summary plant at 1, and `both_array_ends_are_planted` reds
    /// if a future edit collapses them onto one end.
    pub fn elem(self) -> Option<usize> {
        match self {
            Level::Top | Level::TopVersion | Level::KdfParams => None,
            Level::VectorClock | Level::Trash => Some(0),
            Level::Block | Level::BlockSummary => Some(1),
        }
    }
}

/// What the repeated key's SECOND copy contains.
///
/// The accept control is not a shape: it plants nothing, so it is
/// [`Case::Control`] and carries no level at all (#637).
///
/// **There is deliberately no shape breaking §6.2 rules 1, 2 or 3**, and
/// re-adding one would make this corpus reject a CONFORMANT reader. §4.2
/// fixes the order of rule 4 and of the repeated-key rule, and declares
/// the order of rules 1-3 against those two unspecified, because the two
/// reader architectures it admits necessarily detect them at different
/// points. A row pairing a repeat with, say, a non-shortest-form head
/// therefore has two correct answers, and demanding either one outlaws a
/// design §4.2 itself permits.
///
/// An earlier revision of this corpus carried exactly such a row
/// (`top__non_shortest`) to pin that the rule-4 walk is rule-4-ONLY.
/// That scope is a property of one implementation, not of `docs/`, so it
/// is now pinned where it belongs: `conformance.py`'s Section CS asserts
/// directly that `reject_floats_and_tags` returns cleanly for a body
/// whose only fault is a rule-2 or rule-3 violation. That is a sharper
/// pin than the row was, and it claims nothing of anyone else's reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlantedShape {
    /// A second copy that is a VALID value for the key.
    ///
    /// The base case the other three are measured against: it breaks only
    /// crypto-design §6.2 rule 5, so nothing competes with the repeat and
    /// the reported rule is unambiguous. Without it, a reader could report
    /// the repeat for the wrong reason on every remaining row and still
    /// pass.
    WellTyped,
    /// A second copy of the wrong CBOR type for the key (a text string
    /// where §4.2 requires a byte string or an unsigned integer).
    ///
    /// Breaks rule 5 AND the key's declared type. §4.2 requires the
    /// REPEAT to win: a reader must not interpret a repeated key's second
    /// copy at all.
    WrongType,
    /// A second copy of the RIGHT CBOR type whose value overflows the
    /// key's declared width (a `u32` field given 2^40).
    ///
    /// §4.2 ordering 2 names three competing checks -- "the type, range
    /// and version checks on that key's value" -- and this is the second.
    /// Without it the corpus enumerated one of the three and the other
    /// two agreed across the two implementations only BY CONSTRUCTION,
    /// which is the state this corpus exists to replace.
    ///
    /// **Level-restricted**, like [`PlantedShape::BadVersion`]: it needs a
    /// key whose declared width is narrower than CBOR's, which among the
    /// keys this corpus repeats is `kdf_params.iterations` (`u32`) alone.
    /// `counter` is a `u64`, and the uuid keys are byte strings.
    /// [`Planted::new`] refuses it anywhere else.
    OutOfRange,
    /// A second copy that is a well-typed, in-range `u8` carrying a
    /// version this client does not speak.
    ///
    /// The third of §4.2 ordering 2's three competing checks. Its own
    /// level exists for it ([`Level::TopVersion`]) because `manifest_version`
    /// is the only key with a version check, and #587 had just made the
    /// writer half of that check normative -- so the one field whose value
    /// check landed in the immediately preceding slice had no precedence
    /// row at all. **Level-restricted**: [`Planted::new`] refuses it at any
    /// level but [`Level::TopVersion`].
    BadVersion,
    /// A second copy that is a CBOR float.
    ///
    /// Breaks rule 5 AND §6.2 rule 4. §4.2 requires RULE 4 to win,
    /// because it is enforced by a walk of the whole body that completes
    /// before any key is interpreted.
    Float,
    /// A second copy that is a CBOR tag. The rule-4 twin of
    /// [`PlantedShape::Float`].
    ///
    /// Both shapes exist because §6.2 rule 4 forbids two different
    /// things, and a reader that walked for floats but not tags would be
    /// conformant against a corpus carrying only [`PlantedShape::Float`].
    /// They share one [`Expect`] word -- see its doc for why the
    /// DISTINCTION is carried by the label and the bytes rather than by
    /// the column.
    Tag,
}

impl PlantedShape {
    /// Every shape, level-restricted or not.
    pub const ALL: [PlantedShape; 6] = [
        PlantedShape::WellTyped,
        PlantedShape::WrongType,
        PlantedShape::OutOfRange,
        PlantedShape::BadVersion,
        PlantedShape::Float,
        PlantedShape::Tag,
    ];

    /// The four shapes every level admits: the ones [`all_cases`] crosses
    /// with [`Level::ALL`].
    pub const ANY_LEVEL: [PlantedShape; 4] = [
        PlantedShape::WellTyped,
        PlantedShape::WrongType,
        PlantedShape::Float,
        PlantedShape::Tag,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PlantedShape::WellTyped => "well_typed",
            PlantedShape::WrongType => "wrong_type",
            PlantedShape::OutOfRange => "out_of_range",
            PlantedShape::BadVersion => "bad_version",
            PlantedShape::Float => "float",
            PlantedShape::Tag => "tag",
        }
    }

    /// The one level a level-restricted shape may be planted at, or `None`
    /// for a shape every level admits. This is the declaration
    /// [`Planted::new`] enforces. [`PlantedShape::ANY_LEVEL`] is its
    /// hand-written complement, and the entry file's
    /// `a_level_restricted_shape_is_refused_everywhere_but_its_own_level`
    /// restates it on purpose, as an independent second declaration.
    pub fn required_level(self) -> Option<Level> {
        match self {
            PlantedShape::OutOfRange => Some(Level::KdfParams),
            PlantedShape::BadVersion => Some(Level::TopVersion),
            PlantedShape::WellTyped
            | PlantedShape::WrongType
            | PlantedShape::Float
            | PlantedShape::Tag => None,
        }
    }

    /// The rule §4.2 requires for a row planting this shape.
    pub fn expect(self) -> Expect {
        match self {
            PlantedShape::WellTyped
            | PlantedShape::WrongType
            | PlantedShape::OutOfRange
            | PlantedShape::BadVersion => Expect::DuplicateKey,
            PlantedShape::Float | PlantedShape::Tag => Expect::Rule4,
        }
    }
}

/// A repeat planted at one level with one second-copy shape.
///
/// The fields are PRIVATE, so [`Planted::new`] is the only constructor and
/// a level-restricted shape at the wrong level is unconstructible outside
/// this module (#637). As a pair of `pub` fields it was representable, and
/// only `all_cases()` declined to build it.
#[derive(Clone, Copy, Debug)]
pub struct Planted {
    level: Level,
    shape: PlantedShape,
}

impl Planted {
    /// `None` when `shape` is level-restricted to some other level.
    pub fn new(level: Level, shape: PlantedShape) -> Option<Planted> {
        match shape.required_level() {
            Some(only) if only != level => None,
            _ => Some(Planted { level, shape }),
        }
    }

    pub fn level(self) -> Level {
        self.level
    }

    pub fn shape(self) -> PlantedShape {
        self.shape
    }
}

/// What §4.2 requires a conformant reader to report for a row.
///
/// A closed enum rather than a `bool` plus two `Option`s, for the reason
/// #608's review gave `manifest_uniqueness_kat_helpers/cases.rs`'s
/// `Verdict`: the looser shape makes "rejected, but the table says
/// nothing about how" representable, and that degrades silently to
/// "rejected somehow" -- the vacuity #599 removed from this corpus family
/// once already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// The body decodes.
    Accept,
    /// The repeat is reported, naming the repeated key, WITHOUT
    /// interpreting its second copy.
    ///
    /// Carries no payload: this enum is the WIRE vocabulary the `expect`
    /// column spells. The key's name and ordinal are properties of the
    /// ROW, and the assert-time
    /// [`Expectation::DuplicateKey`](super::assert::Expectation::DuplicateKey)
    /// carries them, borrowed from the parsed fixture (#638).
    DuplicateKey,
    /// §6.2 rule 4's whole-body walk fires before any key is
    /// interpreted, so it outranks the repeat.
    ///
    /// ONE word for both the float and the tag shape, deliberately.
    /// Rust's tight spellings -- `CanonicalError::{FloatRejected,
    /// TagRejected}` -- are unavailable across the crate boundary
    /// (`vault::canonical` is `pub(crate)`, `core/src/vault/mod.rs:24`),
    /// exactly as `manifest_canonicality_kat_helpers::assert` records for
    /// its own `FloatWalk` arm. The alternatives were to widen the
    /// crate's public API from inside a test-corpus slice, or to
    /// discriminate on `Display` text -- the substring trap #608's review
    /// found on this corpus family. Neither is worth a distinction the
    /// row's LABEL and its BYTES already carry, the latter pinned by
    /// `every_row_body_matches_the_case_its_label_names`; the tight forms
    /// stay pinned in-crate by `manifest::decode`'s own unit tests.
    Rule4,
}

impl Expect {
    /// The fixture's `expect` column: one closed vocabulary both
    /// languages read.
    pub fn name(self) -> &'static str {
        match self {
            Expect::Accept => "accept",
            Expect::DuplicateKey => "duplicate_key",
            Expect::Rule4 => "rule4",
        }
    }

    /// Every spelling `name` can produce, so a reader can reject an
    /// unrecognised one rather than treating it as "no expectation".
    pub const ALL_NAMES: [&'static str; 3] = ["accept", "duplicate_key", "rule4"];
}

/// One corpus row.
///
/// The accept control is its own variant rather than a shape, so it carries
/// no level that could be ignored (#637).
#[derive(Clone, Copy, Debug)]
pub enum Case {
    /// A body with no repeat at all -- the corpus's accept control.
    ///
    /// Without it every row rejects, and a reader that rejected
    /// everything unconditionally would score a perfect result.
    Control,
    /// A body with one repeated key planted.
    Planted(Planted),
}

impl Case {
    /// `<level>__<shape>`, DERIVED from the plant rather than written
    /// out, so a row whose label disagrees with what it plants is
    /// unconstructible (#613's `Mutation::ReverseArray` lesson).
    pub fn label(&self) -> String {
        match self {
            Case::Control => "control__no_repeat".to_string(),
            Case::Planted(p) => format!("{}__{}", p.level.label(), p.shape.label()),
        }
    }

    /// The repeated key this row names, or `None` where it names none.
    ///
    /// Derived from the level, so a row cannot claim a key its plant did
    /// not touch.
    pub fn field(&self) -> Option<&'static str> {
        self.reported_level().map(Level::key)
    }

    /// The rule §4.2 requires for this row -- derived from the shape, not
    /// stored, so the two cannot disagree.
    pub fn expect(&self) -> Expect {
        match self {
            Case::Control => Expect::Accept,
            Case::Planted(p) => p.shape.expect(),
        }
    }

    /// The level whose repeat this row reports, or `None` where it reports
    /// none (the control, and the rule-4 rows whose walk outranks it).
    fn reported_level(&self) -> Option<Level> {
        match self {
            Case::Planted(p) if p.shape.expect() == Expect::DuplicateKey => Some(p.level),
            _ => None,
        }
    }

    /// The map name `conformance.py`'s `DuplicateMapKey` must report, or
    /// `None` where the row reports no repeat.
    ///
    /// **Python-only, the mirror of [`PlantedBody::dup_index`] being
    /// Rust-only.** `ManifestError::DuplicateKey` carries a field name and
    /// an ordinal but no map name, so the Rust replay cannot assert this
    /// column; it asserts only that the fixture's value matches this
    /// table. It exists because `_LEVEL_KEYS` alone is MANY-TO-ONE --
    /// `block` and `trash` both repeat `block_uuid`, `vector_clock` and
    /// `block_summary` both repeat `counter` -- so before this column four
    /// of the levels were mutually interchangeable on the clean-room side
    /// and a body swap between them passed Section MPR.
    ///
    /// [`PlantedBody::dup_index`]: super::build::PlantedBody::dup_index
    pub fn map_label(&self) -> Option<&'static str> {
        self.reported_level().map(Level::map_label)
    }
}

/// The whole corpus: one accept control, every (level, any-level shape)
/// pair, then the two level-restricted shapes at their one level each.
pub fn all_cases() -> Vec<Case> {
    let planted = |level, shape| {
        Case::Planted(
            Planted::new(level, shape)
                .unwrap_or_else(|| panic!("{shape:?} cannot be planted at {level:?}")),
        )
    };
    let mut out = vec![Case::Control];
    for level in Level::ALL {
        for shape in PlantedShape::ANY_LEVEL {
            out.push(planted(level, shape));
        }
    }
    // Outside the product because each needs a key the other levels do
    // not have: a width-narrowed integer, and the one field carrying a
    // version check. See the two shapes' own docs.
    out.push(planted(Level::KdfParams, PlantedShape::OutOfRange));
    out.push(planted(Level::TopVersion, PlantedShape::BadVersion));
    out
}
