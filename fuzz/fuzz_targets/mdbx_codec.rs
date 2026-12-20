//! MDBX / segment persisted codecs. Nothing may panic. A value that
//! decodes must encode back to the same bytes when the format is canonical.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_db::segments::{next_frame, xseg_header};
use xone_sync::mdbx::codec::{
    body_rlp, dec_account, dec_block, dec_body, dec_diff, dec_header, dec_link, dec_receipts,
    dec_record, enc_block, enc_diff, enc_link, enc_record, header_rlp, receipts_rlp,
};

fuzz_target!(|data: &[u8]| {
    let _ = (
        dec_header(data),
        dec_body(data),
        dec_receipts(data),
        dec_diff(data),
        dec_account(data),
        dec_record(data),
        dec_block(data),
        dec_link(data),
        next_frame(data),
        xseg_header(data),
    );
    if let Some(h) = dec_header(data) {
        let _ = header_rlp(&h);
    }
    if let Some(b) = dec_body(data) {
        let _ = body_rlp(&b);
    }
    if let Some(r) = dec_receipts(data) {
        let _ = receipts_rlp(&r);
    }
    if let Some(d) = dec_diff(data) {
        assert_eq!(dec_diff(&enc_diff(&d)), Some(d));
    }
    if let Some(l) = dec_link(data) {
        assert_eq!(dec_link(&enc_link(&l)), Some(l));
    }
    if let Some(b) = dec_block(data) {
        assert_eq!(
            dec_block(&enc_block(&b)).as_ref().map(enc_block),
            Some(enc_block(&b))
        );
    }
    if let Some(r) = dec_record(data) {
        assert_eq!(
            dec_record(&enc_record(&r)).as_ref().map(enc_record),
            Some(enc_record(&r))
        );
    }
    // walk a concatenated stream of frames; stop at the first invalid prefix
    let mut rest = data;
    while let Some((_, _, n)) = next_frame(rest) {
        rest = &rest[n..];
    }
});
