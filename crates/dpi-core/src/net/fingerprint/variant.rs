//! One edit to a profile's ClientHello, applied to a live connection or printed
//! for inspection.
//!
//! The question a variant answers is "does this one field decide the verdict": a
//! shape a network drops and its near neighbour that it answers differ in a
//! handful of places, and a delta moves exactly one of them. JA4 hides several of
//! those places — it sorts the extension set, ignores the order inside
//! `supported_groups` and `key_share`, and hashes neither a body nor a length —
//! so two shapes with one JA4 can still be told apart by whatever is reading
//! them, and only an edit that changes one field at a time says which field it
//! was.
//!
//! The edits land on the same [`ClientHelloProfile`] the builder filled — the
//! fields the rustls patch reads — so what goes on the wire is what the encoder
//! makes of the change rather than a second implementation of the encoder.

use std::sync::Arc;

use rustls::client::hello_profile::GREASE_EXTENSION_MARKER;
use rustls::client::ClientHelloProfile;
use rustls::ClientConfig;

// The padding code point is `shapes`'s — the records name it in their extension
// order — and the `Padding` variant only needs it to append the slot; the body's
// length comes from `padding_to` (see `TlsShape`).
use super::shapes::EXT_PADDING;

/// One edit to the installed ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelloVariant {
    /// Swap the first two `signature_algorithms`.
    SigalgSwap,
    /// Open the extension list with a GREASE slot, as Chrome does.
    GreaseExtra,
    /// Drop every GREASE value (RFC 8701): the cipher, the supported group, the
    /// version and the extension slots. A browser greases over TCP and does not
    /// over QUIC — measured on a live Chrome's QUIC hello, which carries none —
    /// so the QUIC column applies this, while a shape that greases keeps doing so
    /// on TCP.
    NoGrease,
    /// Append an extension, sent as an empty body.
    AddExtension(u16),
    /// Replace an extension's body, keeping its code point and its place in the
    /// order — the one edit that separates "the type is read" from "the bytes are
    /// read".
    ExtBody(u16, Vec<u8>),
    /// Remove an extension from the order, the raw list and the hello.
    DropExtension(u16),
    /// Append a `supported_groups` entry.
    AddGroup(u16),
    /// Pad the hello to at least this many bytes.
    Padding(u16),
    /// Drop the padding extension.
    NoPadding,
    /// Reverse the ALPN list (and the config's copy, which rustls validates
    /// the server's choice against).
    AlpnReverse,
    /// Cipher suites in wire order, replacing the provider-derived list.
    ///
    /// The suite list is the one field outside the extension block, and the
    /// block's own offset follows its length: a swap of two suites keeps both,
    /// which is the only way to ask whether the *contents* of this list are read
    /// rather than its position. The profile's GREASE slot is added around the
    /// list, not named by it.
    Ciphers(Vec<u16>),
    /// The exact extension order, with the per-connection shuffle turned off:
    /// one order rather than the set of orders a Chromium draws. A GREASE slot is
    /// named with [`GREASE_EXTENSION_MARKER`] (`0x0a0a`), since the value itself
    /// is drawn per connection.
    ExtOrder(Vec<u16>),
    /// `supported_groups` in wire order.
    Groups(Vec<u16>),
    /// The groups a key share is sent for, in wire order.
    KeyShares(Vec<u16>),
    /// Pin the GREASE ECH payload to exactly this many bytes.
    ///
    /// A shape draws one of the four BoringSSL estimates per connection (a
    /// payload of 144, 176, 208 or 240 bytes), so no two of its hellos are the
    /// same length — and a length is what a middlebox that hashes neither body
    /// nor extension set can still read. This pins one, which is what comparing
    /// a hello against a single capture byte for byte needs.
    EchLen(u16),
    /// Several edits applied in the order they are written. A key that reads a
    /// configuration rather than a field — a group list *and* the shares sent for
    /// it — can only be told from a key that reads one of them by moving both in
    /// the same hello.
    Chain(Vec<HelloVariant>),
}

/// Why [`HelloVariant::parse`] refused a string.
///
/// A type, not the bare `String` it used to be: the text of every variant is the
/// one the `String` error carried, so a message reads exactly as before, and a
/// caller that wants to know *which* part was wrong can match instead of parsing
/// prose.
#[derive(Debug, thiserror::Error)]
pub enum HelloVariantError {
    /// A `name:argument` part that is neither decimal nor `0x`-prefixed hex.
    #[error("{text}: `{part}` is not a code point")]
    NotACodePoint {
        /// The whole text being parsed, as the caller wrote it.
        text: String,
        /// The part that is not a code point.
        part: String,
    },
    /// A list-taking variant with no argument at all.
    #[error("{text} wants a comma-separated list of code points")]
    EmptyList {
        /// The whole text being parsed.
        text: String,
    },
    /// `ext-body` with no `<id>:<hex>` argument.
    #[error("{text} wants a code point and hex bytes")]
    MissingBody {
        /// The whole text being parsed.
        text: String,
    },
    /// `ext-body`'s hex does not come in byte-sized pairs.
    #[error("{text}: hex bytes must come in pairs")]
    OddHex {
        /// The whole text being parsed.
        text: String,
    },
    /// `ext-body`'s hex holds a pair that is not a byte.
    #[error("{text}: bad byte")]
    BadByte {
        /// The whole text being parsed.
        text: String,
    },
    /// The name is not one the help lists.
    #[error("unknown variant `{other}`")]
    UnknownVariant {
        /// The name that was written.
        other: String,
    },
}

impl HelloVariant {
    /// Parses `name[:argument]`. The names are the ones the help lists, and every
    /// code point is decimal or `0x`-prefixed hex.
    pub fn parse(text: &str) -> Result<Self, HelloVariantError> {
        // `a;b` is two edits at once. A code point list is comma-separated and a
        // body is hex, so the semicolon is free to mean "and then".
        if text.contains(';') {
            return text.split(';').map(Self::parse).collect::<Result<Vec<_>, _>>().map(Self::Chain);
        }
        let (name, argument) = text.split_once(':').unwrap_or((text, ""));
        let number = |part: &str| -> Result<u16, HelloVariantError> {
            let part = part.trim();
            let parsed = match part.strip_prefix("0x") {
                Some(hex) => u16::from_str_radix(hex, 16),
                None => part.parse::<u16>(),
            };
            parsed.map_err(|_| HelloVariantError::NotACodePoint {
                text: text.to_string(),
                part: part.to_string(),
            })
        };
        let one = || number(argument);
        let list = || -> Result<Vec<u16>, HelloVariantError> {
            if argument.is_empty() {
                return Err(HelloVariantError::EmptyList { text: text.to_string() });
            }
            argument.split(',').map(number).collect()
        };
        // `ext-body:<id>:<hex>`: the code point first, the bytes after it, in the
        // hex the harness prints (`00 03 02 68 32` and `0003026832` both read).
        let body = || -> Result<Self, HelloVariantError> {
            let (id, hex) = argument
                .split_once(':')
                .ok_or_else(|| HelloVariantError::MissingBody { text: text.to_string() })?;
            let id = number(id)?;
            let digits: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            if !digits.len().is_multiple_of(2) {
                return Err(HelloVariantError::OddHex { text: text.to_string() });
            }
            let bytes = (0..digits.len())
                .step_by(2)
                .map(|i| {
                    u8::from_str_radix(&digits[i..i + 2], 16)
                        .map_err(|_| HelloVariantError::BadByte { text: text.to_string() })
                })
                .collect::<Result<Vec<u8>, HelloVariantError>>()?;
            Ok(Self::ExtBody(id, bytes))
        };
        match name {
            "sigalg-swap" => Ok(Self::SigalgSwap),
            "+grease" => Ok(Self::GreaseExtra),
            "-grease" => Ok(Self::NoGrease),
            "+ext" => one().map(Self::AddExtension),
            "ext-body" => body(),
            "-ext" => one().map(Self::DropExtension),
            "+group" => one().map(Self::AddGroup),
            "padding" => one().map(Self::Padding),
            "no-padding" => Ok(Self::NoPadding),
            "alpn-reverse" => Ok(Self::AlpnReverse),
            "ciphers" => list().map(Self::Ciphers),
            "ext-order" => list().map(Self::ExtOrder),
            "groups" => list().map(Self::Groups),
            "key-shares" => list().map(Self::KeyShares),
            "ech-len" => one().map(Self::EchLen),
            other => Err(HelloVariantError::UnknownVariant { other: other.to_string() }),
        }
    }

    /// The variant's own spelling, the one [`Self::parse`] accepts.
    pub fn name(&self) -> String {
        fn list(ids: &[u16]) -> String {
            ids.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
        }
        match self {
            Self::SigalgSwap => "sigalg-swap".into(),
            Self::GreaseExtra => "+grease".into(),
            Self::NoGrease => "-grease".into(),
            Self::AddExtension(id) => format!("+ext:{id}"),
            Self::ExtBody(id, body) => {
                let hex: String = body.iter().map(|byte| format!("{byte:02x}")).collect();
                format!("ext-body:{id}:{hex}")
            }
            Self::DropExtension(id) => format!("-ext:{id}"),
            Self::AddGroup(id) => format!("+group:{id}"),
            Self::Padding(n) => format!("padding:{n}"),
            Self::NoPadding => "no-padding".into(),
            Self::AlpnReverse => "alpn-reverse".into(),
            Self::Ciphers(suites) => format!("ciphers:{}", list(suites)),
            Self::ExtOrder(order) => format!("ext-order:{}", list(order)),
            Self::Groups(groups) => format!("groups:{}", list(groups)),
            Self::KeyShares(groups) => format!("key-shares:{}", list(groups)),
            Self::EchLen(bytes) => format!("ech-len:{bytes}"),
            Self::Chain(parts) => parts.iter().map(Self::name).collect::<Vec<_>>().join(";"),
        }
    }

    /// Applies the edit. `alpn_protocols` is the config's own copy of the list
    /// rustls validates the server's choice against; it is kept in step because a
    /// hello that offers what the config does not makes every server answer
    /// `SelectedUnofferedApplicationProtocol`.
    ///
    /// Crate-private: `ClientHelloProfile` exists only in the patched rustls
    /// (`vendor/rustls/README-PATCH.md`), so naming this signature outside the
    /// crate would put the fork in a caller's source. [`install_variant`] is the
    /// entry point that takes a `ClientConfig` instead.
    pub(crate) fn apply(&self, hello: &mut ClientHelloProfile, alpn_protocols: &mut Vec<Vec<u8>>) {
        match self {
            Self::SigalgSwap => {
                if let Some(schemes) = hello.signature_schemes.as_mut()
                    && schemes.len() > 1
                {
                    schemes.swap(0, 1);
                }
            }
            Self::GreaseExtra => {
                if let Some(order) = hello.extension_order.as_mut() {
                    order.insert(0, GREASE_EXTENSION_MARKER);
                }
                hello.grease = true;
            }
            Self::NoGrease => {
                // The slots go with the flag: the hook draws the cipher, the
                // group and the version from `grease`, and pushes the extension
                // bodies from the markers in the order.
                if let Some(order) = hello.extension_order.as_mut() {
                    order.retain(|ext| *ext != GREASE_EXTENSION_MARKER);
                }
                hello.grease = false;
            }
            Self::AddExtension(id) => {
                if let Some(order) = hello.extension_order.as_mut()
                    && !order.contains(id)
                {
                    order.push(*id);
                }
                hello.suppress_extensions.retain(|ext| ext != id);
                // A body the profile supplies verbatim is written before rustls
                // looks for a typed value, so an id rustls has no encoder for is
                // emitted as an empty extension rather than refused.
                hello.raw_extensions.retain(|(ext, _)| ext != id);
                hello.raw_extensions.push((*id, Vec::new()));
            }
            Self::ExtBody(id, body) => {
                hello.suppress_extensions.retain(|ext| ext != id);
                // The profile's own verbatim entry goes first, so replacing it is
                // what changes the bytes: the code point and its place in the
                // order stay, only the body moves.
                hello.raw_extensions.retain(|(ext, _)| ext != id);
                hello.raw_extensions.push((*id, body.clone()));
                if let Some(order) = hello.extension_order.as_mut()
                    && !order.contains(id)
                {
                    order.push(*id);
                }
            }
            Self::DropExtension(id) => {
                if let Some(order) = hello.extension_order.as_mut() {
                    order.retain(|ext| ext != id);
                }
                hello.raw_extensions.retain(|(ext, _)| ext != id);
                // An extension missing from the order is still sent, only later.
                hello.suppress_extensions.push(*id);
            }
            Self::AddGroup(id) => {
                if let Some(groups) = hello.groups.as_mut() {
                    groups.push(*id);
                }
            }
            Self::Padding(floor) => {
                hello.padding_to = Some(*floor);
                if let Some(order) = hello.extension_order.as_mut()
                    && !order.contains(&EXT_PADDING)
                {
                    order.push(EXT_PADDING);
                }
            }
            Self::NoPadding => hello.padding_to = None,
            Self::AlpnReverse => {
                if let Some(protocols) = hello.alpn.as_mut() {
                    protocols.reverse();
                    *alpn_protocols = protocols.clone();
                }
            }
            Self::Ciphers(suites) => hello.cipher_suites = Some(suites.clone()),
            Self::ExtOrder(order) => {
                hello.extension_order = Some(order.clone());
                // A shuffle would overwrite the order on the way out, so pinning
                // one order means the shuffle goes off with it.
                hello.permute_extensions = false;
            }
            Self::Groups(groups) => hello.groups = Some(groups.clone()),
            Self::KeyShares(groups) => hello.key_share_groups = Some(groups.clone()),
            Self::EchLen(bytes) => hello.ech_payload_len = Some(*bytes),
            Self::Chain(parts) => {
                for part in parts {
                    part.apply(hello, alpn_protocols);
                }
            }
        }
    }
}

/// Installs `variant` on the config's ClientHello, in place.
///
/// `false` when the config presents no profile — the rustls baseline is its own
/// hello, which has no fields to edit.
///
/// Crate-private: the `ClientConfig` it takes is rustls's, but the field it
/// writes (`config.hello_profile`) is the patch's, so the function only exists
/// while `vendor/rustls` is the rustls this crate builds against. Callers reach
/// it through [`crate::net::tls::create_tls_config_variant`].
pub(crate) fn install_variant(config: &mut ClientConfig, variant: &HelloVariant) -> bool {
    let Some(shared) = config.hello_profile.as_ref() else {
        return false;
    };
    // The factory hands out an `Arc` (a verifying shape is cached and shared),
    // and this edit is private to the run: unwrap it into an owned profile.
    let mut edited = (**shared).clone();
    variant.apply(&mut edited, &mut config.alpn_protocols);
    config.hello_profile = Some(Arc::new(edited));
    // The hook answers for the extensions the profile advertises, and the edit
    // just changed them: a variant that adds, drops or rewrites ALPS (17513) or
    // `channel_id` (30032) would otherwise leave the message the *previous* body
    // is owed — one the server never asked for. Same derivation the builder uses.
    crate::net::tls::install_follow_up(config);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::fingerprint::TlsFingerprint;
    use crate::net::ja3::{extensions, is_grease};
    use crate::net::ja4::client_hello_ja4;
    use crate::net::tls::{hello_record, hello_record_with, TlsProfile};

    /// The hello `fingerprint` sends with `variant` applied.
    fn shaped(fingerprint: TlsFingerprint, variant: &str) -> Vec<u8> {
        let variant = HelloVariant::parse(variant).expect("a variant the help lists");
        hello_record_with(&TlsProfile::insecure(fingerprint), Some(&variant))
    }

    /// The bodies of one extension in a hello.
    fn body(record: &[u8], wanted: u16) -> Vec<u8> {
        extensions(&record[5..])
            .into_iter()
            .find(|(ext_type, _)| *ext_type == wanted)
            .map(|(_, body)| body.to_vec())
            .unwrap_or_default()
    }

    /// `supported_groups` as the wire order of its entries, GREASE filtered —
    /// a greasing profile opens the list with a GREASE group of its own.
    fn groups(record: &[u8]) -> Vec<u16> {
        let body = body(record, 10);
        body[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair))
            .filter(|group| !is_grease(*group))
            .collect()
    }

    /// The groups a key share is sent for, in wire order, GREASE filtered.
    fn shares(record: &[u8]) -> Vec<u16> {
        let body = body(record, 51);
        let mut out = Vec::new();
        let mut i = 2; // the vector's own length
        while i + 4 <= body.len() {
            out.push(u16::from_be_bytes([body[i], body[i + 1]]));
            i += 4 + u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        }
        out.into_iter().filter(|group| !is_grease(*group)).collect()
    }

    /// The cipher suites the hello offers, in wire order, GREASE filtered.
    fn ciphers(record: &[u8]) -> Vec<u16> {
        let hello = &record[9..]; // past the record header and the handshake header
        let at = 35 + usize::from(hello[34]); // version, random, session id
        let len = usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
        hello[at + 2..at + 2 + len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair))
            .filter(|suite| !is_grease(*suite))
            .collect()
    }

    /// The extension type order, GREASE slots kept as their own value.
    fn order(record: &[u8]) -> Vec<u16> {
        extensions(&record[5..]).into_iter().map(|(ext_type, _)| ext_type).collect()
    }

    /// The same order with every GREASE value folded onto the marker: the value
    /// itself is drawn per connection, so two hellos of one shape never share it.
    fn order_shape(record: &[u8]) -> Vec<u16> {
        order(record)
            .into_iter()
            .map(|ext_type| if is_grease(ext_type) { GREASE_EXTENSION_MARKER } else { ext_type })
            .collect()
    }

    #[test]
    fn dropping_an_extension_takes_it_out_of_the_hello() {
        // `chrome107` sends ALPS (17513) and padding; dropping the ALPS entry
        // leaves the rest of the hello as it was and moves the JA4 with it, which
        // is what makes a one-field edit readable in a verdict.
        let plain = shaped(TlsFingerprint::Chrome107, "no-padding");
        let dropped = shaped(TlsFingerprint::Chrome107, "-ext:17513");
        assert!(order(&plain).contains(&17513));
        assert!(!order(&dropped).contains(&17513));
        assert_eq!(order(&plain).len(), order(&dropped).len() + 1);
        assert_ne!(client_hello_ja4(&plain), client_hello_ja4(&dropped));
    }

    #[test]
    fn a_group_list_is_written_in_wire_order() {
        let record = shaped(TlsFingerprint::Chrome146, "groups:29,4588,23");
        assert_eq!(groups(&record), vec![29, 4588, 23]);
    }

    #[test]
    fn a_key_share_list_is_what_the_hello_carries() {
        let drawn = shaped(TlsFingerprint::Chrome146, "groups:4588,29,23");
        let named = shaped(TlsFingerprint::Chrome146, "key-shares:29");
        // The hybrid group's share and its component's against the one the list
        // names: the body is the only place the difference shows.
        assert_eq!(shares(&named), vec![29]);
        assert!(shares(&drawn).len() > shares(&named).len());
    }

    #[test]
    fn a_cipher_list_is_what_the_hello_offers() {
        // The suite list is the one field outside the extension block, and the
        // block's own offset follows its length. A swap of two suites moves
        // neither, so a verdict read against it answers whether the *contents* of
        // this list are compared — the question an addition of a suite, which
        // shifts everything behind it by two bytes, cannot ask on its own.
        let plain = hello_record(&TlsProfile::insecure(TlsFingerprint::Chrome146));
        let swapped = shaped(
            TlsFingerprint::Chrome146,
            "ciphers:4865,4867,4866,49195,49199,49196,49200,52393,52392,49171,49172,156,157,47,53",
        );
        assert_eq!(ciphers(&plain)[..3], [4865, 4866, 4867]);
        assert_eq!(ciphers(&swapped)[..3], [4865, 4867, 4866]);
        assert_eq!(ciphers(&plain).len(), ciphers(&swapped).len(), "a swap moves no offset");
        // JA4 sorts the suite list before hashing it, so a swap is invisible to
        // it while an addition is not — the same asymmetry the extension order
        // shows, and the reason a verdict has to be read with a variant.
        assert_eq!(client_hello_ja4(&plain), client_hello_ja4(&swapped));
        let added = shaped(
            TlsFingerprint::Chrome146,
            "ciphers:4865,4866,4867,49195,49199,49196,49200,52393,52392,49171,49172,156,157,47,53,255",
        );
        assert_ne!(client_hello_ja4(&plain), client_hello_ja4(&added));
    }

    #[test]
    fn an_extension_order_is_pinned_without_the_shuffle() {
        // `chrome146` shuffles its order per connection, so the pinned order is
        // the only one it can be asked to send twice.
        let first = shaped(TlsFingerprint::Chrome146, "ext-order:0,23,65281,10,11,35,16,5,13,18,51,45,43,27,17613,65037");
        let second = shaped(TlsFingerprint::Chrome146, "ext-order:0,23,65281,10,11,35,16,5,13,18,51,45,43,27,17613,65037");
        assert_eq!(order(&first), order(&second));
        // ECH and PSK are required last by the specification and are placed
        // outside the profile's order, so the tail is theirs in both.
        let tail = &order(&first)[order(&first).len() - 2..];
        assert!(tail.contains(&65037) || tail.contains(&41));
    }

    #[test]
    fn an_extension_order_can_place_the_encrypted_client_hello() {
        // The bundle's own hello carries ECH ahead of its key share, which the
        // specification's "ECH last" rule would otherwise override. A pinned
        // order has to be the order that reaches the wire: without this, the
        // delta silently measures a shape nobody can send, and the field it was
        // meant to move is the one it cannot.
        let pinned = shaped(
            TlsFingerprint::Chrome146,
            "ext-order:0x0a0a,51,10,11,16,0,43,45,23,65037,5,18,17613,13,65281,35,27,0x0a0a",
        );
        let pinned_order = order(&pinned);
        let ech = pinned_order.iter().position(|ext| *ext == 65037).expect("ECH is sent");
        let share = pinned_order.iter().position(|ext| *ext == 51).expect("a key share is sent");
        assert!(ech > share, "ECH keeps the position the order names: {pinned_order:?}");
        assert_ne!(ech, pinned_order.len() - 1, "and is not moved to the tail: {pinned_order:?}");
        // And nothing is sent twice: the rule that would move ECH must not also
        // append a second copy of it behind the profile's own.
        assert_eq!(pinned_order.len(), 18, "{pinned_order:?}");
        let mut unique = pinned_order.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), pinned_order.len(), "no extension twice: {pinned_order:?}");
        // A profile that does not name ECH keeps the rule — the tail is still
        // where an unlisted ECH goes.
        let unlisted = shaped(TlsFingerprint::Chrome146, "ext-order:0,23,65281,10,11,35,16,5,13,18,51,45,43,27,17613");
        assert_eq!(order(&unlisted).last(), Some(&65037));
    }

    /// The payload length a GREASE ECH body declares: `type(1) suite(4)
    /// config_id(1) enc<2+len> payload<2+len>` — the layout the shape test reads.
    fn ech_payload_len(record: &[u8]) -> usize {
        let body = body(record, 65037);
        let enc_len = u16::from_be_bytes([body[6], body[7]]) as usize;
        u16::from_be_bytes([body[8 + enc_len], body[9 + enc_len]]) as usize
    }

    #[test]
    fn a_pinned_ech_length_is_the_payload_the_hello_carries() {
        // The four a browser draws, and one it never sends: pinning is what makes
        // two hellos comparable byte for byte, and the payload's length is the
        // only place the difference shows — the suite, the `config_id` and the
        // encapsulation key are the same either way.
        for pinned in [144u16, 176, 208, 240, 160] {
            let record = shaped(TlsFingerprint::Chrome146, &format!("ech-len:{pinned}"));
            assert_eq!(ech_payload_len(&record), usize::from(pinned), "ech-len:{pinned}");
        }
        // Unpinned, the shape keeps BoringSSL's draw: sixteen connections give
        // more than one length, and every one of them is one of the four.
        let drawn: std::collections::BTreeSet<usize> = (0..16)
            .map(|_| {
                ech_payload_len(&hello_record(&TlsProfile::insecure(TlsFingerprint::Chrome146)))
            })
            .collect();
        assert!(
            drawn.iter().all(|len| [144, 176, 208, 240].contains(len)),
            "a drawn payload is one of the four a browser sends: {drawn:?}"
        );
        assert!(drawn.len() > 1, "the draw is per connection: {drawn:?}");
    }

    #[test]
    fn a_body_swap_keeps_the_type_and_changes_the_bytes() {
        // `chrome107`'s ALPS carries `00 03 02 68 32`; replacing the body leaves
        // the code point and its place in the order alone, which is the one edit
        // that tells "the type is read" from "the bytes are read".
        let plain = hello_record(&TlsProfile::insecure(TlsFingerprint::Chrome107));
        let swapped = shaped(TlsFingerprint::Chrome107, "ext-body:17513:0003026833");
        assert_eq!(body(&plain, 17513), vec![0x00, 0x03, 0x02, b'h', b'2']);
        assert_eq!(body(&swapped, 17513), vec![0x00, 0x03, 0x02, b'h', b'3']);
        assert_eq!(order_shape(&plain), order_shape(&swapped));
        // JA4 hashes the type set, so a body swap is invisible to it — which is
        // the whole reason the verdict has to be read with a variant.
        assert_eq!(client_hello_ja4(&plain), client_hello_ja4(&swapped));
    }

    #[test]
    fn a_chain_moves_every_field_it_names() {
        // A group list and the shares sent for it are one configuration: moving
        // the list alone leaves shares for groups the hello no longer offers, so a
        // key that reads the pair has to be asked with both in one hello.
        let plain = hello_record(&TlsProfile::insecure(TlsFingerprint::Chrome146));
        let chained = shaped(TlsFingerprint::Chrome146, "groups:29,23,24;key-shares:29");
        assert_ne!(groups(&plain), vec![29, 23, 24]);
        assert_eq!(groups(&chained), vec![29, 23, 24]);
        assert_eq!(shares(&chained), vec![29]);
        assert!(shares(&plain).len() > 1);
        // The halves are the deltas the help lists, and the chain is their sum.
        let only_groups = shaped(TlsFingerprint::Chrome146, "groups:29,23,24");
        assert_eq!(groups(&only_groups), groups(&chained));
        assert_ne!(shares(&only_groups), shares(&chained));
    }

    #[test]
    fn a_variant_names_itself_the_way_it_parses() {
        for text in [
            "sigalg-swap",
            "+grease",
            "-grease",
            "+ext:65037",
            "ext-body:17513:0003026832",
            "-ext:17513",
            "+group:29",
            "padding:1200",
            "no-padding",
            "alpn-reverse",
            "ciphers:4865,4866,4867",
            "ext-order:0,23,65281",
            "groups:29,4588,23",
            "key-shares:29",
            "ech-len:176",
            "groups:29,23,24;key-shares:29",
            "-ext:17513;no-padding",
        ] {
            let variant = HelloVariant::parse(text).expect("a variant the help lists");
            assert_eq!(variant.name(), text);
            assert_eq!(HelloVariant::parse(&variant.name()).expect("round trip"), variant);
        }
        assert!(HelloVariant::parse("nonsense").is_err());
        assert!(HelloVariant::parse("+ext:banana").is_err());
        assert!(HelloVariant::parse("groups:").is_err());
    }

    /// Re-adding or supplying a body for a previously dropped extension must
    /// clear it from `suppress_extensions`, and repeated `+ext` must replace
    /// rather than duplicate the extension in `raw_extensions` or on the wire.
    #[test]
    fn re_adding_or_overriding_a_dropped_extension_clears_suppression_and_deduplicates() {
        let readded = shaped(TlsFingerprint::Chrome107, "-ext:17513;+ext:17513");
        assert_eq!(
            order(&readded).iter().filter(|ext| **ext == 17513).count(),
            1,
            "re-added extension must appear once after clearing suppression"
        );
        assert!(body(&readded, 17513).is_empty());

        let replaced = shaped(TlsFingerprint::Chrome107, "-ext:17513;ext-body:17513:0003026833");
        assert_eq!(
            order(&replaced).iter().filter(|ext| **ext == 17513).count(),
            1,
            "ext-body after drop must clear suppression"
        );
        assert_eq!(body(&replaced, 17513), vec![0x00, 0x03, 0x02, b'h', b'3']);

        let deduped = shaped(TlsFingerprint::Chrome107, "+ext:17513;+ext:17513");
        assert_eq!(
            order(&deduped).iter().filter(|ext| **ext == 17513).count(),
            1,
            "repeated +ext must not emit duplicate extensions"
        );
    }
}
