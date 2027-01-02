use crate::{err, ArpHardwareId, EtherType, LinuxNonstandardEtherType};

/// The protocol field in a Linux Cooked Capture v1 (SLL) header.
///
/// The same value can identify different protocols depending on the ARP
/// hardware type. Conversion fails for unsupported hardware types.
///
/// ```
/// use etherparse::{ArpHardwareId, EtherType, LinuxSllProtocolType};
///
/// let ethernet = LinuxSllProtocolType::try_from((ArpHardwareId::ETHERNET, 0x0800)).unwrap();
/// assert_eq!(ethernet, LinuxSllProtocolType::EtherType(EtherType::IPV4));
///
/// let netlink = LinuxSllProtocolType::try_from((ArpHardwareId::NETLINK, 0x0800)).unwrap();
/// assert_eq!(netlink, LinuxSllProtocolType::NetlinkProtocolType(0x0800));
/// assert_eq!(u16::from(netlink), 0x0800);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum LinuxSllProtocolType {
    /// The protocol type should be ignored
    Ignored(u16),
    /// Netlink protocol type of the encapsulated payload
    NetlinkProtocolType(u16),
    /// Generic Routing Encapsulation protocol type for the encapsulated payload
    GenericRoutingEncapsulationProtocolType(u16),
    /// EtherType of the encapsulated payload
    EtherType(EtherType),
    /// Non-standard ether types of the encapsulated payload
    LinuxNonstandardEtherType(LinuxNonstandardEtherType),
}

impl LinuxSllProtocolType {
    pub const SUPPORTED_ARPHWD: [ArpHardwareId; 6] = [
        ArpHardwareId::NETLINK,
        ArpHardwareId::IPGRE,
        ArpHardwareId::IEEE80211_RADIOTAP,
        ArpHardwareId::FRAD,
        ArpHardwareId::ETHERNET,
        ArpHardwareId::PPP,
    ];

    pub fn change_value(&mut self, value: u16) {
        *self = match *self {
            LinuxSllProtocolType::Ignored(_) => LinuxSllProtocolType::Ignored(value),
            LinuxSllProtocolType::NetlinkProtocolType(_) => {
                LinuxSllProtocolType::NetlinkProtocolType(value)
            }
            LinuxSllProtocolType::GenericRoutingEncapsulationProtocolType(_) => {
                LinuxSllProtocolType::GenericRoutingEncapsulationProtocolType(value)
            }
            LinuxSllProtocolType::EtherType(_)
            | LinuxSllProtocolType::LinuxNonstandardEtherType(_) => {
                match LinuxNonstandardEtherType::try_from(value) {
                    Ok(v) => LinuxSllProtocolType::LinuxNonstandardEtherType(v),
                    Err(_) => LinuxSllProtocolType::EtherType(EtherType(value)),
                }
            }
        }
    }
}

impl TryFrom<(ArpHardwareId, u16)> for LinuxSllProtocolType {
    type Error = err::linux_sll::HeaderError;

    fn try_from(
        (arp_hardware_id, protocol_type): (ArpHardwareId, u16),
    ) -> Result<Self, Self::Error> {
        match arp_hardware_id {
            ArpHardwareId::NETLINK => Ok(LinuxSllProtocolType::NetlinkProtocolType(protocol_type)),
            ArpHardwareId::IPGRE => {
                Ok(LinuxSllProtocolType::GenericRoutingEncapsulationProtocolType(protocol_type))
            }
            ArpHardwareId::IEEE80211_RADIOTAP => Ok(LinuxSllProtocolType::Ignored(protocol_type)),
            ArpHardwareId::FRAD => Ok(LinuxSllProtocolType::Ignored(protocol_type)),
            ArpHardwareId::ETHERNET | ArpHardwareId::PPP => {
                match LinuxNonstandardEtherType::try_from(protocol_type) {
                    Ok(v) => Ok(LinuxSllProtocolType::LinuxNonstandardEtherType(v)),
                    Err(_) => Ok(LinuxSllProtocolType::EtherType(EtherType(protocol_type))),
                }
            }
            _ => Err(err::linux_sll::HeaderError::UnsupportedArpHardwareId {
                arp_hardware_type: arp_hardware_id,
            }),
        }
    }
}

impl From<LinuxSllProtocolType> for u16 {
    fn from(value: LinuxSllProtocolType) -> u16 {
        match value {
            LinuxSllProtocolType::Ignored(value) => value,
            LinuxSllProtocolType::NetlinkProtocolType(value) => value,
            LinuxSllProtocolType::GenericRoutingEncapsulationProtocolType(value) => value,
            LinuxSllProtocolType::EtherType(value) => value.into(),
            LinuxSllProtocolType::LinuxNonstandardEtherType(value) => value.into(),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn change_ethernet_protocol() {
        let mut protocol = LinuxSllProtocolType::EtherType(EtherType::IPV4);
        protocol.change_value(u16::from(LinuxNonstandardEtherType::CAN));
        assert_eq!(
            protocol,
            LinuxSllProtocolType::LinuxNonstandardEtherType(LinuxNonstandardEtherType::CAN)
        );
        protocol.change_value(u16::from(EtherType::IPV4));
        assert_eq!(protocol, LinuxSllProtocolType::EtherType(EtherType::IPV4));
    }

    #[test]
    fn change_non_ethernet_protocol_preserves_variant() {
        use LinuxSllProtocolType::{
            GenericRoutingEncapsulationProtocolType, Ignored, NetlinkProtocolType,
        };

        let ipv4 = u16::from(EtherType::IPV4);
        for (mut protocol, expected) in [
            (Ignored(0), Ignored(ipv4)),
            (NetlinkProtocolType(0), NetlinkProtocolType(ipv4)),
            (
                GenericRoutingEncapsulationProtocolType(0),
                GenericRoutingEncapsulationProtocolType(ipv4),
            ),
        ] {
            protocol.change_value(ipv4);
            assert_eq!(protocol, expected);
        }
    }

    #[test]
    fn try_from_pair_arp_hardware_id_u16() {
        assert_eq!(
            LinuxSllProtocolType::try_from((ArpHardwareId::NETLINK, 123)),
            Ok(LinuxSllProtocolType::NetlinkProtocolType(123))
        );
        assert_eq!(
            LinuxSllProtocolType::try_from((ArpHardwareId::IPGRE, 123)),
            Ok(LinuxSllProtocolType::GenericRoutingEncapsulationProtocolType(123))
        );
        assert_eq!(
            LinuxSllProtocolType::try_from((ArpHardwareId::IEEE80211_RADIOTAP, 123)),
            Ok(LinuxSllProtocolType::Ignored(123))
        );
        assert_eq!(
            LinuxSllProtocolType::try_from((ArpHardwareId::FRAD, 123)),
            Ok(LinuxSllProtocolType::Ignored(123))
        );
        assert_eq!(
            LinuxSllProtocolType::try_from((
                ArpHardwareId::ETHERNET,
                u16::from(LinuxNonstandardEtherType::N802_3)
            )),
            Ok(LinuxSllProtocolType::LinuxNonstandardEtherType(
                LinuxNonstandardEtherType::N802_3
            ))
        );
        assert_eq!(
            LinuxSllProtocolType::try_from((ArpHardwareId::ETHERNET, u16::from(EtherType::IPV4))),
            Ok(LinuxSllProtocolType::EtherType(EtherType::IPV4))
        );
        assert_eq!(
            LinuxSllProtocolType::try_from((
                ArpHardwareId::PPP,
                u16::from(LinuxNonstandardEtherType::N802_3)
            )),
            Ok(LinuxSllProtocolType::LinuxNonstandardEtherType(
                LinuxNonstandardEtherType::N802_3
            ))
        );
        assert_eq!(
            LinuxSllProtocolType::try_from((ArpHardwareId::PPP, u16::from(EtherType::IPV4))),
            Ok(LinuxSllProtocolType::EtherType(EtherType::IPV4))
        );
    }
}
