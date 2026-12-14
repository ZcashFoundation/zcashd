use std::{
    convert::{TryFrom, TryInto},
    ffi::{CStr, CString},
    ptr::{self, NonNull},
};

use libc::{c_char, c_void};
use zcash_address::{
    unified::{
        self, Container, DataTypecode, Encoding, MetadataItem, MetadataTypecode, PqReceiver,
        Revision, Typecode, Uitem, PQ_RECEIVER_BYTES,
    },
    ToAddress, TryFromAddress, ZcashAddress,
};
use zcash_protocol::consensus::NetworkType;

pub type UnifiedAddressObj = NonNull<c_void>;
pub type AddOrchardReceiverCb =
    unsafe extern "C" fn(ua: Option<UnifiedAddressObj>, orchard: *const orchard::Address) -> bool;
pub type AddReceiverCb =
    unsafe extern "C" fn(ua: Option<UnifiedAddressObj>, raw: *const u8) -> bool;
/// Receives a post-quantum receiver's 33 bytes: the scheme, then the commitment.
pub type AddPqReceiverCb =
    unsafe extern "C" fn(ua: Option<UnifiedAddressObj>, raw: *const u8) -> bool;
/// Receives a metadata item: its typecode and its data as Common encodes it.
pub type AddMetadataCb = unsafe extern "C" fn(
    ua: Option<UnifiedAddressObj>,
    typecode: u32,
    data: *const u8,
    len: usize,
) -> bool;
pub type UnknownReceiverCb = unsafe extern "C" fn(
    ua: Option<UnifiedAddressObj>,
    typecode: u32,
    data: *const u8,
    len: usize,
) -> bool;
pub type GetTypecodeCb = unsafe extern "C" fn(ua: Option<UnifiedAddressObj>, index: usize) -> u32;
pub type GetReceiverLenCb =
    unsafe extern "C" fn(ua: Option<UnifiedAddressObj>, index: usize) -> usize;
pub type GetReceiverDataCb =
    unsafe extern "C" fn(ua: Option<UnifiedAddressObj>, index: usize, data: *mut u8, length: usize);

pub(crate) fn network_from_cstr(network: *const c_char) -> Option<NetworkType> {
    match unsafe { CStr::from_ptr(network) }.to_str().unwrap() {
        "main" => Some(NetworkType::Main),
        "test" => Some(NetworkType::Test),
        "regtest" => Some(NetworkType::Regtest),
        s => {
            tracing::error!("Unsupported network type string '{}'", s);
            None
        }
    }
}

struct UnifiedAddressHelper {
    net: NetworkType,
    ua: unified::Address,
}

impl TryFromAddress for UnifiedAddressHelper {
    type Error = ();

    fn try_from_unified(
        net: NetworkType,
        ua: unified::Address,
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        Ok(Self { net, ua })
    }
}

impl UnifiedAddressHelper {
    #[allow(clippy::too_many_arguments)]
    fn into_cpp(
        self,
        network: NetworkType,
        ua_obj: Option<UnifiedAddressObj>,
        revision_out: *mut u8,
        orchard_cb: Option<AddOrchardReceiverCb>,
        sapling_cb: Option<AddReceiverCb>,
        p2sh_cb: Option<AddReceiverCb>,
        p2pkh_cb: Option<AddReceiverCb>,
        pq_cb: Option<AddPqReceiverCb>,
        unknown_cb: Option<UnknownReceiverCb>,
        metadata_cb: Option<AddMetadataCb>,
    ) -> bool {
        if self.net != network {
            tracing::error!(
                "Unified Address is for {:?} but node is on {:?}",
                self.net,
                network
            );
            return false;
        }

        // Common has applied every ZIP 316 container rule of the address's revision.
        // The C++ `UnifiedAddress` keeps the revision and the metadata items, so that it
        // re-encodes the address with the items it was parsed from.
        unsafe {
            *revision_out = match self.ua.revision() {
                Revision::R0 => 0,
                Revision::R2 => 2,
            }
        };

        let receivers_ok = self.ua.items().into_iter().all(|receiver| match receiver {
            unified::Receiver::Orchard(data) => {
                // ZIP 316: Consumers MUST reject Unified Addresses/Viewing Keys in
                // which any constituent Item does not meet the validation
                // requirements of its encoding.
                let addr = orchard::Address::from_raw_address_bytes(&data);
                if addr.is_none().into() {
                    tracing::error!("Unified Address contains invalid Orchard receiver");
                    false
                } else {
                    unsafe { (orchard_cb.unwrap())(ua_obj, Box::into_raw(Box::new(addr.unwrap()))) }
                }
            }
            unified::Receiver::Sapling(data) => {
                // ZIP 316: Consumers MUST reject Unified Addresses/Viewing Keys in
                // which any constituent Item does not meet the validation
                // requirements of its encoding.
                if sapling::PaymentAddress::from_bytes(&data).is_none() {
                    tracing::error!("Unified Address contains invalid Sapling receiver");
                    false
                } else {
                    unsafe { (sapling_cb.unwrap())(ua_obj, data.as_ptr()) }
                }
            }
            unified::Receiver::P2sh(data) => unsafe { (p2sh_cb.unwrap())(ua_obj, data.as_ptr()) },
            unified::Receiver::P2pkh(data) => unsafe { (p2pkh_cb.unwrap())(ua_obj, data.as_ptr()) },
            // ZIP 273: a receiver with a scheme that this node does not define still
            // parses. The wallet decides whether it can pay it.
            unified::Receiver::PqTransparent(receiver) => unsafe {
                (pq_cb.unwrap())(ua_obj, receiver.as_bytes().as_ptr())
            },
            unified::Receiver::Unknown { typecode, data } => unsafe {
                (unknown_cb.unwrap())(ua_obj, typecode, data.as_ptr(), data.len())
            },
        });

        receivers_ok
            && self.ua.metadata_items().into_iter().all(|item| {
                let data = item.data();
                unsafe {
                    (metadata_cb.unwrap())(
                        ua_obj,
                        u32::from(item.typecode()),
                        data.as_ptr(),
                        data.len(),
                    )
                }
            })
    }
}

#[no_mangle]
pub extern "C" fn zcash_address_parse_unified(
    encoded: *const c_char,
    network: *const c_char,
    ua_obj: Option<UnifiedAddressObj>,
    revision_out: *mut u8,
    orchard_cb: Option<AddOrchardReceiverCb>,
    sapling_cb: Option<AddReceiverCb>,
    p2sh_cb: Option<AddReceiverCb>,
    p2pkh_cb: Option<AddReceiverCb>,
    pq_cb: Option<AddPqReceiverCb>,
    unknown_cb: Option<UnknownReceiverCb>,
    metadata_cb: Option<AddMetadataCb>,
) -> bool {
    let network = match network_from_cstr(network) {
        Some(net) => net,
        None => return false,
    };
    // A string that is not UTF-8 is no address; the wallet fuzz entry point passes such strings.
    let encoded = match unsafe { CStr::from_ptr(encoded) }.to_str() {
        Ok(encoded) => encoded,
        Err(_) => return false,
    };

    let addr = match ZcashAddress::try_from_encoded(encoded) {
        Ok(addr) => addr,
        Err(e) => {
            tracing::error!("{}", e);
            return false;
        }
    };

    let ua: UnifiedAddressHelper = match addr.convert() {
        Ok(ua) => ua,
        Err(_) => {
            // `KeyIO::DecodePaymentAddress` handles the rest of the address kinds.
            return false;
        }
    };

    ua.into_cpp(
        network,
        ua_obj,
        revision_out,
        orchard_cb,
        sapling_cb,
        p2sh_cb,
        p2pkh_cb,
        pq_cb,
        unknown_cb,
        metadata_cb,
    )
}

/// Rebuilds a metadata item from the typecode and data that `into_cpp` passed out.
fn metadata_item(typecode: u32, data: Vec<u8>) -> Result<MetadataItem, unified::ParseError> {
    let invalid = |data: &[u8]| {
        unified::ParseError::InvalidEncoding(format!(
            "Metadata item {typecode:#x} has {} bytes",
            data.len()
        ))
    };
    let typecode = match Typecode::try_from(typecode)? {
        Typecode::Metadata(typecode) => typecode,
        Typecode::Data(_) => {
            return Err(unified::ParseError::InvalidEncoding(format!(
                "Typecode {typecode:#x} is not a metadata typecode"
            )))
        }
    };
    Ok(match typecode {
        MetadataTypecode::ExpiryHeight => MetadataItem::ExpiryHeight(u32::from_le_bytes(
            data.as_slice().try_into().map_err(|_| invalid(&data))?,
        )),
        MetadataTypecode::ExpiryTime => MetadataItem::ExpiryTime(u64::from_le_bytes(
            data.as_slice().try_into().map_err(|_| invalid(&data))?,
        )),
        MetadataTypecode::Unknown(typecode) => MetadataItem::Unknown { typecode, data },
    })
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn zcash_address_serialize_unified(
    network: *const c_char,
    ua_obj: Option<UnifiedAddressObj>,
    revision: u8,
    receivers_len: usize,
    typecode_cb: Option<GetTypecodeCb>,
    receiver_len_cb: Option<GetReceiverLenCb>,
    receiver_cb: Option<GetReceiverDataCb>,
    metadata_len: usize,
    metadata_typecode_cb: Option<GetTypecodeCb>,
    metadata_data_len_cb: Option<GetReceiverLenCb>,
    metadata_data_cb: Option<GetReceiverDataCb>,
) -> *mut c_char {
    let network = match network_from_cstr(network) {
        Some(net) => net,
        None => return ptr::null_mut(),
    };
    let revision = match revision {
        0 => Revision::R0,
        2 => Revision::R2,
        r => {
            tracing::error!("Unknown Unified Address revision {}", r);
            return ptr::null_mut();
        }
    };

    let receivers: Vec<Uitem<unified::Receiver>> = match (0..receivers_len)
        .map(|i| {
            Ok(Uitem::Data(
                match unsafe { (typecode_cb.unwrap())(ua_obj, i) }.try_into()? {
                    Typecode::Data(DataTypecode::Orchard) => {
                        let mut data = [0; 43];
                        unsafe { (receiver_cb.unwrap())(ua_obj, i, data.as_mut_ptr(), data.len()) };
                        unified::Receiver::Orchard(data)
                    }
                    Typecode::Data(DataTypecode::Sapling) => {
                        let mut data = [0; 43];
                        unsafe { (receiver_cb.unwrap())(ua_obj, i, data.as_mut_ptr(), data.len()) };
                        unified::Receiver::Sapling(data)
                    }
                    Typecode::Data(DataTypecode::P2sh) => {
                        let mut data = [0; 20];
                        unsafe { (receiver_cb.unwrap())(ua_obj, i, data.as_mut_ptr(), data.len()) };
                        unified::Receiver::P2sh(data)
                    }
                    Typecode::Data(DataTypecode::P2pkh) => {
                        let mut data = [0; 20];
                        unsafe { (receiver_cb.unwrap())(ua_obj, i, data.as_mut_ptr(), data.len()) };
                        unified::Receiver::P2pkh(data)
                    }
                    Typecode::Data(DataTypecode::PqTransparent) => {
                        let mut data = [0; PQ_RECEIVER_BYTES];
                        unsafe { (receiver_cb.unwrap())(ua_obj, i, data.as_mut_ptr(), data.len()) };
                        unified::Receiver::PqTransparent(PqReceiver::from_bytes(data))
                    }
                    Typecode::Data(DataTypecode::Unknown(typecode)) => {
                        let data_len = unsafe { (receiver_len_cb.unwrap())(ua_obj, i) };
                        let mut data = vec![0; data_len];
                        unsafe { (receiver_cb.unwrap())(ua_obj, i, data.as_mut_ptr(), data_len) };
                        unified::Receiver::Unknown { typecode, data }
                    }
                    Typecode::Metadata(_) => {
                        return Err(unified::ParseError::InvalidEncoding(
                            "A metadata typecode cannot identify a receiver".to_owned(),
                        ));
                    }
                },
            ))
        })
        .chain((0..metadata_len).map(|i| {
            let typecode = unsafe { (metadata_typecode_cb.unwrap())(ua_obj, i) };
            let data_len = unsafe { (metadata_data_len_cb.unwrap())(ua_obj, i) };
            let mut data = vec![0; data_len];
            unsafe { (metadata_data_cb.unwrap())(ua_obj, i, data.as_mut_ptr(), data_len) };
            metadata_item(typecode, data).map(Uitem::Metadata)
        }))
        .collect::<Result<_, unified::ParseError>>()
    {
        Ok(receivers) => receivers,
        Err(e) => {
            tracing::error!("{}", e);
            return ptr::null_mut();
        }
    };

    // Common checks every container rule of the revision. The decoded-items constructor
    // accepts what a parsed address holds, such as an unknown receiver beside a PQ
    // receiver, so that an address the node parsed re-encodes unchanged. Common picks
    // the Revision 2 prefix from the contents: `tu` when the address holds a transparent
    // or PQ receiver, `zu` otherwise.
    let ua = match unified::Address::try_from_decoded_items(revision, receivers) {
        Ok(ua) => ua,
        Err(e) => {
            tracing::error!("{}", e);
            return ptr::null_mut();
        }
    };

    let addr = ZcashAddress::from_unified(network, ua);

    CString::new(addr.to_string()).unwrap().into_raw()
}

/// Parses a PQ lookup string (Common `pq_lookup::parse`): a Revision 2 `tu` address for
/// `network` whose only data item is one post-quantum receiver. Writes the receiver's 33
/// bytes to `receiver_out`.
#[no_mangle]
pub extern "C" fn zcash_address_parse_pq_lookup(
    encoded: *const c_char,
    network: *const c_char,
    receiver_out: *mut u8,
) -> bool {
    let network = match network_from_cstr(network) {
        Some(net) => net,
        None => return false,
    };
    let encoded = match unsafe { CStr::from_ptr(encoded) }.to_str() {
        Ok(encoded) => encoded,
        Err(_) => return false,
    };
    match unified::pq_lookup::parse(encoded, network) {
        Ok(lookup) => {
            let receiver_out =
                unsafe { std::slice::from_raw_parts_mut(receiver_out, PQ_RECEIVER_BYTES) };
            receiver_out.copy_from_slice(lookup.receiver().as_bytes());
            true
        }
        Err(e) => {
            tracing::debug!("{}", e);
            false
        }
    }
}

/// Encodes the canonical PQ lookup string (Common `pq_lookup::encode`) for the receiver
/// whose 33 bytes are at `receiver`.
#[no_mangle]
pub extern "C" fn zcash_address_encode_pq_lookup(
    network: *const c_char,
    receiver: *const u8,
) -> *mut c_char {
    let network = match network_from_cstr(network) {
        Some(net) => net,
        None => return ptr::null_mut(),
    };
    let bytes: [u8; PQ_RECEIVER_BYTES] =
        unsafe { std::slice::from_raw_parts(receiver, PQ_RECEIVER_BYTES) }
            .try_into()
            .expect("the slice has PQ_RECEIVER_BYTES bytes");
    let encoded = unified::pq_lookup::encode(network, PqReceiver::from_bytes(bytes));
    CString::new(encoded).unwrap().into_raw()
}

#[no_mangle]
pub extern "C" fn zcash_address_string_free(encoded: *mut c_char) {
    if !encoded.is_null() {
        let _ = unsafe { CString::from_raw(encoded) };
    }
}
