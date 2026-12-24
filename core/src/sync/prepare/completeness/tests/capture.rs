//! The warn-line capture tests, split out of `completeness`'s test module to
//! keep it under the 500-line threshold (#972).

use super::*;

/// Every `first_unusable` field the warn events inside `f` carry.
///
/// The capture is the process-wide default, installed once, and records
/// only on a thread inside this function. A scoped `with_default` lost
/// events (#972): while it is the only dispatcher, a callsite's first
/// registration takes its interest from the REGISTERING thread's default,
/// so a test thread with none cached `Interest::never` for everyone.
fn captured_first_unusable(f: impl FnOnce()) -> Vec<String> {
    use std::cell::RefCell;
    use std::sync::Once;
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};

    thread_local! {
        static SEEN: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
    }
    struct Capture;
    struct Fields<'a>(&'a mut Vec<String>);
    impl Visit for Fields<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "first_unusable" {
                self.0.push(format!("{value:?}"));
            }
        }
    }
    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            SEEN.with_borrow_mut(|seen| {
                if let Some(seen) = seen {
                    event.record(&mut Fields(seen));
                }
            });
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        tracing::subscriber::set_global_default(Capture)
            .expect("nothing else in this test binary installs a global subscriber");
    });
    // shortcut: a thread mid-way through registering a callsite as the
    // global default goes in can still store `never` after this; that
    // window is once per process and nanoseconds wide; if this still
    // flakes, install the capture before any test thread starts.
    tracing::callsite::rebuild_interest_cache();
    SEEN.set(Some(Vec::new()));
    f();
    SEEN.take().expect("captures do not nest")
}

/// The refusal's warn line names the refused block's own recorded file,
/// not another block's (#792).
#[test]
fn a_refusal_logs_the_refused_blocks_unusable_file() {
    let file = |name: &str| UnusableFile {
        path: PathBuf::from(name),
        cause: crate::sync::bundle::UnusableCause::BadSignature,
    };
    let unusable = [([0x01; 16], file("/other")), (BLOCK, file("/mine"))]
        .into_iter()
        .collect();
    let collisions = [(BLOCK, TrashCollision::TrashedVersionUnavailable)]
        .into_iter()
        .collect();
    let copies = [copy_holding(b"copy", vec![vc(COPY_DEVICE, 1)])];
    let logged = captured_first_unusable(|| {
        assert!(ensure_trash_collisions_are_decided(&collisions, &unusable).is_err());
        let got = ensure_uncovered_copies_are_readable(
            &BLOCK,
            &[vc(CANONICAL_DEVICE, 2)],
            None,
            &copies,
            &[],
            &unusable,
        );
        assert!(got.is_err());
    });
    let want = "/mine: signature does not verify".to_owned();
    assert_eq!(logged, vec![want.clone(), want]);
}

/// A thread with no capture that reaches the warn callsite first, while a
/// capture is live, must not make the capture miss it (#972). Run alone
/// (`--exact`) it is the first to register the callsite.
#[test]
fn a_capture_survives_another_thread_registering_the_callsite_first() {
    let collisions = [(BLOCK, TrashCollision::TrashedVersionUnavailable)]
        .into_iter()
        .collect();
    let logged = captured_first_unusable(|| {
        std::thread::scope(|s| {
            s.spawn(|| ensure_trash_collisions_are_decided(&collisions, &BTreeMap::new()));
        });
        assert!(ensure_trash_collisions_are_decided(&collisions, &BTreeMap::new()).is_err());
    });
    assert_eq!(logged, vec![first_unusable(None)]);
}
