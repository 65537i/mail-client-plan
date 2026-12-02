#![no_main]

use std::io;

use libfuzzer_sys::fuzz_target;

#[path = "../../src/mime_bounded_poc.rs"]
#[allow(dead_code)]
mod mime_bounded_poc;

use mime_bounded_poc::{DecodeBudget, MimeDocument, MimePartKind, StructureBudget};

fn cancel_after_checks(mut checks: usize) -> impl FnMut() -> bool {
    move || {
        if checks == 0 {
            true
        } else {
            checks -= 1;
            false
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = mime_bounded_poc::Message::parse(data);
    let mut parse_cancelled =
        cancel_after_checks(data.first().copied().unwrap_or_default() as usize);
    let _ = mime_bounded_poc::Message::parse_cancellable(data, &mut parse_cancelled);

    let Ok(document) = MimeDocument::parse(data) else {
        return;
    };

    let mut structure_budget = StructureBudget::new();
    let mut structure_cancelled =
        cancel_after_checks(data.first().copied().unwrap_or_default() as usize);
    let _ = MimeDocument::parse_nested_cancellable(
        data,
        0,
        &mut structure_budget,
        &mut structure_cancelled,
    );

    for (index, part) in document.parts().iter().enumerate() {
        let headers = part.header_range();
        let body = part.body_range();
        assert!(headers.start <= headers.end && headers.end <= data.len());
        assert!(body.start <= body.end && body.end <= data.len());
        assert!(part.parent().is_none_or(|parent| parent < index));

        if part.kind() != MimePartKind::Multipart {
            let mut sink = io::sink();
            let _ = document.decode_part_to_with_diagnostics(
                index,
                false,
                &mut DecodeBudget::new(),
                &mut sink,
            );
            let _ = document.decode_text_part_to_with_diagnostics(
                index,
                false,
                &mut DecodeBudget::new(),
                &mut sink,
            );
            if part.kind() == MimePartKind::EncapsulatedMessage {
                let _ = document.decode_encapsulated_part_to(
                    index,
                    false,
                    &mut DecodeBudget::new(),
                    &mut sink,
                );
                let checks = data.get(index + 2).copied().unwrap_or_default() as usize % 8;
                let mut encapsulated_cancelled = cancel_after_checks(checks);
                let _ = document.decode_encapsulated_part_to_cancellable(
                    index,
                    false,
                    &mut DecodeBudget::new(),
                    &mut sink,
                    &mut encapsulated_cancelled,
                );
            }
            let mut decode_cancelled =
                cancel_after_checks(data.get(index).copied().unwrap_or_default() as usize);
            let _ = document.decode_part_to_cancellable(
                index,
                false,
                &mut DecodeBudget::new(),
                &mut sink,
                &mut decode_cancelled,
            );
            let mut text_cancelled =
                cancel_after_checks(data.get(index + 1).copied().unwrap_or_default() as usize);
            let _ = document.decode_text_part_to_cancellable(
                index,
                false,
                &mut DecodeBudget::new(),
                &mut sink,
                &mut text_cancelled,
            );
        }
    }
});
