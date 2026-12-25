// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::error::{Error, Fallible};
use s2n_tls_sys::*;
use std::fmt;

// ClientHello is an opaque wrapper struct around `s2n_client_hello`. Note that
// the size of this type is not known, and as such it can only be used through
// references and pointers.
//
// This implementation is motivated by the different memory management required
// for different s2n_client_hello pointers. `s2n_client_hello_parse_message`
// returns a `*mut s2n_client_hello` which owns its own memory. This neatly fits
//  the "smart pointer" pattern and can be represented as a `Box<T>`.
//
// `s2n_connection_get_client_hello` returns a `*mut s2n_client_hello` which
// references memory owned by the connection, and therefore must not outlive
// the connection struct. This is best represented as a reference tied to the
// lifetime of the `Connection` struct.

pub struct ClientHello(s2n_client_hello);

impl ClientHello {
    /// Corresponds to [`s2n_client_hello_parse_message`].
    ///
    /// The bytes must include the message header.
    pub fn parse_client_hello(hello: &[u8]) -> Result<Box<Self>, crate::error::Error> {
        crate::init::init();
        let handle = unsafe {
            s2n_client_hello_parse_message(hello.as_ptr(), hello.len() as u32).into_result()?
        };
        let client_hello = handle.as_ptr() as *mut ClientHello;
        // safety: s2n_client_hello_parse_message returns a pointer that "owns"
        // its memory. This memory must be cleaned up by the application. The
        // Box<Self> will call Self::Drop when it goes out of scope so memory
        // will be automatically managed.
        unsafe { Ok(Box::from_raw(client_hello)) }
    }

    // this accepts a mut ref instead of a pointer, so that lifetimes are nicely
    // calculated for us. As is always the case, the reference must not be null.
    // this is marked "pub(crate)" to expose it to the connection module but
    // prevent it from being used externally.
    pub(crate) fn from_ptr(hello: &s2n_client_hello) -> &Self {
        // SAFETY: casting *s2n_client_hello <-> *ClientHello: For repr(Rust),
        // repr(packed(N)), repr(align(N)), and repr(C) structs: if all fields of a
        // struct have size 0, then the struct has size 0.
        // https://rust-lang.github.io/unsafe-code-guidelines/layout/structs-and-tuples.html#zero-sized-structs
        unsafe { &*(hello as *const s2n_client_hello as *const ClientHello) }
    }

    // SAFETY: casting *const s2n_client_hello -> *mut s2n_client_hello: This is
    // safe as long as the data is not actually mutated. As authors of s2n-tls,
    // we know that the get_hash and get_fingerprint methods do not mutate the
    // data, and use mut pointers as a matter of convention because it makes
    // working with s2n_stuffers and s2n_blobs easier.
    pub(crate) fn deref_mut_ptr(&self) -> *mut s2n_client_hello {
        &self.0 as *const s2n_client_hello as *mut s2n_client_hello
    }

    /// Corresponds to [`s2n_client_hello_get_session_id`], but also
    /// calls [`s2n_client_hello_get_session_id_length`].
    pub fn session_id(&self) -> Result<Vec<u8>, Error> {
        let mut session_id_length = 0;
        unsafe {
            s2n_client_hello_get_session_id_length(self.deref_mut_ptr(), &mut session_id_length)
                .into_result()?;
        }

        let mut session_id = vec![0; session_id_length as usize];
        let mut out_length = 0;
        unsafe {
            s2n_client_hello_get_session_id(
                self.deref_mut_ptr(),
                session_id.as_mut_ptr(),
                &mut out_length,
                session_id_length,
            )
            .into_result()?;
        }
        Ok(session_id)
    }

    /// Corresponds to [`s2n_client_hello_get_server_name`], but also
    /// calls [`s2n_client_hello_get_server_name_length`].
    pub fn server_name(&self) -> Result<Vec<u8>, Error> {
        let mut server_name_length = 0;
        unsafe {
            s2n_client_hello_get_server_name_length(self.deref_mut_ptr(), &mut server_name_length)
                .into_result()?;
        }

        let mut server_name = vec![0; server_name_length as usize];
        let mut out_length = 0;
        unsafe {
            s2n_client_hello_get_server_name(
                self.deref_mut_ptr(),
                server_name.as_mut_ptr(),
                server_name_length,
                &mut out_length,
            )
            .into_result()?;
        }
        Ok(server_name)
    }

    /// Corresponds to [`s2n_client_hello_get_random`].
    ///
    /// Returns the 32-byte client random from the ClientHello message. The
    /// random bytes in the message returned by [`Self::raw_message`] are
    /// zeroed out, so this accessor is the only way to read them.
    pub fn random(&self) -> Result<[u8; 32], Error> {
        let mut out = [0u8; 32];
        unsafe {
            s2n_client_hello_get_random(self.deref_mut_ptr(), out.as_mut_ptr(), out.len() as u32)
                .into_result()?;
        }
        Ok(out)
    }

    /// Corresponds to [`s2n_client_hello_get_supported_groups`], but also
    /// calls [`s2n_client_hello_get_extension_length`].
    ///
    /// Returns the IANA values of the groups in the supported_groups extension.
    /// Returns an error if the extension is absent or malformed.
    pub fn supported_groups(&self) -> Result<Vec<u16>, Error> {
        // SAFETY: s2n_client_hello_get_supported_groups only reads `ch`, and fails with
        // S2N_ERR_INSUFFICIENT_MEM_SIZE before writing if the list exceeds the capacity it is given.
        unsafe {
            self.groups_list(
                s2n_tls_extension_type::SUPPORTED_GROUPS,
                2,
                s2n_client_hello_get_supported_groups,
            )
        }
    }

    /// Corresponds to [`s2n_client_hello_get_key_share_groups`], but also
    /// calls [`s2n_client_hello_get_extension_length`].
    ///
    /// Returns the IANA values of the groups the client sent key shares for, in
    /// the client's order and exactly as sent. Returns an error if the key_share
    /// extension is absent, as from a client that does not offer TLS1.3, or
    /// malformed.
    ///
    /// After a HelloRetryRequest, a connection's ClientHello is the second one,
    /// which holds only the share the server requested; call this from the
    /// ClientHello callback to see the shares the client sent first.
    pub fn key_share_groups(&self) -> Result<Vec<u16>, Error> {
        // SAFETY: s2n_client_hello_get_key_share_groups only reads `ch`, and fails with
        // S2N_ERR_INSUFFICIENT_MEM_SIZE before writing if the list exceeds the capacity it is given.
        unsafe {
            self.groups_list(
                s2n_tls_extension_type::KEY_SHARE,
                4,
                s2n_client_hello_get_key_share_groups,
            )
        }
    }

    /// Calls `get_groups` with a buffer sized for the list in the `extension_type`
    /// extension, whose entries each take at least `min_entry_size` bytes of the
    /// extension, and returns the groups it reports.
    ///
    /// # Safety
    ///
    /// `get_groups` must only read the ClientHello, write at most the capacity
    /// it is passed to the groups pointer and never access it beyond that (the
    /// pointer is dangling when the capacity is 0), and report through the
    /// count pointer how many values it wrote.
    unsafe fn groups_list(
        &self,
        extension_type: s2n_tls_extension_type::Type,
        min_entry_size: usize,
        get_groups: unsafe extern "C" fn(
            *mut s2n_client_hello,
            *mut u16,
            u16,
            *mut u16,
        ) -> libc::c_int,
    ) -> Result<Vec<u16>, Error> {
        let extension_length = unsafe {
            s2n_client_hello_get_extension_length(self.deref_mut_ptr(), extension_type)
                .into_result()?
        };
        // The extension can't hold more entries than this.
        let groups_count_max = u16::try_from(extension_length / min_entry_size).unwrap_or(u16::MAX);

        let mut groups = vec![0; groups_count_max as usize];
        let mut groups_count = 0;
        // SAFETY: `groups` holds `groups_count_max` values, which the caller
        // guarantees `get_groups` stays within.
        unsafe {
            get_groups(
                self.deref_mut_ptr(),
                groups.as_mut_ptr(),
                groups_count_max,
                &mut groups_count,
            )
            .into_result()?;
        }
        groups.truncate(groups_count as usize);
        Ok(groups)
    }

    /// Corresponds to [`s2n_client_hello_get_raw_message`], but also
    /// calls [`s2n_client_hello_get_raw_message_length`].
    ///
    /// The returned bytes do not include the message header.
    pub fn raw_message(&self) -> Result<Vec<u8>, Error> {
        let message_length =
            unsafe { s2n_client_hello_get_raw_message_length(self.deref_mut_ptr()).into_result()? };

        let mut raw_message = vec![0; message_length];
        unsafe {
            s2n_client_hello_get_raw_message(
                self.deref_mut_ptr(),
                raw_message.as_mut_ptr(),
                message_length as u32,
            )
            .into_result()?
        };
        Ok(raw_message)
    }
}

impl Drop for ClientHello {
    /// Corresponds to [`s2n_client_hello_free`].
    fn drop(&mut self) {
        let mut client_hello: *mut s2n_client_hello = &mut self.0;
        // ignore failures. There isn't anything to be done to handle them, but
        // allowing the program to continue is preferable to crashing.
        let _ = unsafe {
            s2n_tls_sys::s2n_client_hello_free(std::ptr::addr_of_mut!(client_hello)).into_result()
        };
    }
}

impl fmt::Debug for ClientHello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let session_id = self.session_id().map_err(|_| fmt::Error)?;
        let session_id = hex::encode(session_id);
        let message_head = self.raw_message().map_err(|_| fmt::Error)?;
        f.debug_struct("ClientHello")
            .field("session_id", &session_id)
            .field("message_len", &(message_head.len()))
            .finish_non_exhaustive()
    }
}

// Leftover from when fingerprinting was implemented in this module
#[cfg(feature = "unstable-fingerprint")]
pub use crate::fingerprint::FingerprintType;

#[cfg(test)]
mod tests {
    use crate::client_hello::ClientHello;

    #[test]
    fn invalid_client_bytes() {
        let raw_client_hello_bytes =
            "random_value_that_is_unlikely_to_be_valid_client_hello".as_bytes();
        let result = ClientHello::parse_client_hello(raw_client_hello_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn server_name() {
        let raw_client_hello = vec![
            0x01, 0x00, 0x00, 0xEC, 0x03, 0x03, 0x90, 0xe8, 0xcc, 0xee, 0xe5, 0x70, 0xa2, 0xa1,
            0x2f, 0x6b, 0x69, 0xd2, 0x66, 0x96, 0x0f, 0xcf, 0x20, 0xd5, 0x32, 0x6e, 0xc4, 0xb2,
            0x8c, 0xc7, 0xbd, 0x0a, 0x06, 0xc2, 0xa5, 0x14, 0xfc, 0x34, 0x20, 0xaf, 0x72, 0xbf,
            0x39, 0x99, 0xfb, 0x20, 0x70, 0xc3, 0x10, 0x83, 0x0c, 0xee, 0xfb, 0xfa, 0x72, 0xcc,
            0x5d, 0xa8, 0x99, 0xb4, 0xc5, 0x53, 0xd6, 0x3d, 0xa0, 0x53, 0x7a, 0x5c, 0xbc, 0xf5,
            0x0b, 0x00, 0x1e, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x2c, 0xc0,
            0x30, 0xc0, 0x0a, 0xc0, 0x09, 0xc0, 0x13, 0xc0, 0x14, 0x00, 0x33, 0x00, 0x39, 0x00,
            0x2f, 0x00, 0x35, 0x00, 0x0a, 0x01, 0x00, 0x00, 0x85, 0x00, 0x00, 0x00, 0x23, 0x00,
            0x21, 0x00, 0x00, 0x1e, 0x69, 0x6e, 0x63, 0x6f, 0x6d, 0x69, 0x6e, 0x67, 0x2e, 0x74,
            0x65, 0x6c, 0x65, 0x6d, 0x65, 0x74, 0x72, 0x79, 0x2e, 0x6d, 0x6f, 0x7a, 0x69, 0x6c,
            0x6c, 0x61, 0x2e, 0x6f, 0x72, 0x67, 0x00, 0x17, 0x00, 0x00, 0xff, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00,
            0x19, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x10, 0x00,
            0x0e, 0x00, 0x0c, 0x02, 0x68, 0x32, 0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e,
            0x31, 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x18,
            0x00, 0x16, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
            0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x03, 0x02, 0x01, 0x00, 0x1c, 0x00, 0x02,
            0x40, 0x00,
        ];
        let client_hello = ClientHello::parse_client_hello(raw_client_hello.as_slice()).unwrap();
        let server_name = client_hello.server_name().unwrap();
        assert_eq!("incoming.telemetry.mozilla.org".as_bytes(), server_name);
    }

    /// Wraps `extensions` in a minimal ClientHello message, including the
    /// message header.
    fn client_hello_with_extensions(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        // random
        body.extend_from_slice(&[0x01; 32]);
        // empty session id
        body.push(0x00);
        // cipher suites: TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        // compression methods: null
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);

        let mut message = vec![0x01];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        message
    }

    #[test]
    fn groups() {
        let extensions = [
            // supported_groups: GREASE, X25519MLKEM768, x25519, secp256r1
            0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x0a, 0x0a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17,
            // key_share: GREASE with a 1-byte share, X25519MLKEM768 with an empty
            // share, then x25519 with a 2-byte share
            0x00, 0x33, 0x00, 0x11, 0x00, 0x0f, 0x0a, 0x0a, 0x00, 0x01, 0x00, 0x11, 0xec, 0x00,
            0x00, 0x00, 0x1d, 0x00, 0x02, 0xaa, 0xbb,
        ];
        let raw_client_hello = client_hello_with_extensions(&extensions);
        let client_hello = ClientHello::parse_client_hello(&raw_client_hello).unwrap();

        assert_eq!(
            client_hello.supported_groups().unwrap(),
            [0x0a0a, 0x11ec, 0x001d, 0x0017]
        );
        assert_eq!(
            client_hello.key_share_groups().unwrap(),
            [0x0a0a, 0x11ec, 0x001d]
        );
    }

    #[test]
    fn groups_without_extensions() {
        let raw_client_hello = client_hello_with_extensions(&[]);
        let client_hello = ClientHello::parse_client_hello(&raw_client_hello).unwrap();

        for result in [
            client_hello.supported_groups(),
            client_hello.key_share_groups(),
        ] {
            assert_eq!(result.unwrap_err().name(), "S2N_ERR_EXTENSION_NOT_RECEIVED");
        }
    }

    /// The buffer bound is tight for a supported_groups extension: its 18
    /// bytes hold 8 groups, and 18 / 2 is 9.
    #[test]
    fn supported_groups_fill_bound() {
        let extensions = [
            0x00, 0x0a, 0x00, 0x12, 0x00, 0x10, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04,
            0x00, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00, 0x08,
        ];
        let raw_client_hello = client_hello_with_extensions(&extensions);
        let client_hello = ClientHello::parse_client_hello(&raw_client_hello).unwrap();

        assert_eq!(
            client_hello.supported_groups().unwrap(),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
    }

    /// The buffer bound is exact for a key_share extension of empty shares:
    /// its 34 bytes hold 8 entries, and 34 / 4 is 8.
    #[test]
    fn key_share_groups_fill_bound() {
        let extensions = [
            0x00, 0x33, 0x00, 0x22, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
            0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x06,
            0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00,
        ];
        let raw_client_hello = client_hello_with_extensions(&extensions);
        let client_hello = ClientHello::parse_client_hello(&raw_client_hello).unwrap();

        assert_eq!(
            client_hello.key_share_groups().unwrap(),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
    }
}
