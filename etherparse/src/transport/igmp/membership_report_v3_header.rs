/// IGMPv3 Membership Report Message header part.
///
/// Note that the checksum is not stored in this type and is stored in
/// [`crate::IgmpHeader`].
///
/// ```text
/// 0                   1                   2                   3
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// |  Type = 0x22  |    Reserved   |           Checksum            |  | part of header &
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  | this type
/// |             Flags             |  Number of Group Records (M)  |  ↓
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// |                                                               |  |
/// .                                                               .  |
/// .                        Group Record [1]                       .  |
/// .                                                               .  |
/// |                                                               |  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  |
/// |                                                               |  |
/// .                                                               .  |
/// .                        Group Record [2]                       .  | part of payload
/// .                                                               .  |
/// |                                                               |  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  |
/// |                               .                               |  |
/// .                               .                               .  |
/// |                               .                               |  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  |
/// |                                                               |  |
/// .                                                               .  |
/// .                        Group Record [M]                       .  |
/// .                                                               .  |
/// |                                                               |  ↓
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MembershipReportV3Header {
    /// Additional `Flags`.
    ///
    /// Documented in the IANA page
    /// <https://www.iana.org/assignments/igmp-type-numbers/igmp-type-numbers.xhtml#igmp-mld-report-message-flags>.
    pub flags: [u8; 2],

    /// The number of group records in the membership report
    pub num_of_records: u16,
}

impl MembershipReportV3Header {
    /// Number of bytes/octets an [`MembershipReportV3Header`] takes up in serialized form.
    pub const LEN: usize = 8;

    /// Mask for the Extension flag (E), the most significant bit of `flags[0]`
    /// (RFC 9279, Section 3.4 and RFC 9778, Section 2.3).
    pub const FLAGS_0_EXTENSION_MASK: u8 = 0b1000_0000;
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{IgmpHeader, IgmpType};

    #[test]
    fn extension_mask() {
        fn has_extension(bytes: &[u8]) -> bool {
            let (header, _) = IgmpHeader::from_slice(bytes).unwrap();
            let IgmpType::MembershipReportV3(report) = header.igmp_type else {
                panic!("expected MembershipReportV3");
            };
            report.flags[0] & MembershipReportV3Header::FLAGS_0_EXTENSION_MASK != 0
        }

        // Report with a zero-length No-op TLV (RFC 9279, Section 4).
        let extended = [0x22, 0, 0x5d, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0];
        let unassigned = [0x22, 0, 0xdc, 0xff, 0x01, 0, 0, 0];
        assert!(has_extension(&extended));
        assert!(!has_extension(&unassigned));
    }
}
