use crate::*;

/// Adapter returned by [`TcpOptionsIterator::elements`] and [`TcpOptions::elements_iter`].
#[derive(Clone, Eq, PartialEq)]
pub struct TcpOptionElementsIter<'a> {
    pub(super) iter: TcpOptionsIterator<'a>,
}

impl<'a> TcpOptionElementsIter<'a> {
    /// Returns the bytes not yet processed by the underlying iterator.
    #[inline]
    pub fn rest(&self) -> &'a [u8] {
        self.iter.rest()
    }
}

impl Iterator for TcpOptionElementsIter<'_> {
    type Item = Result<TcpOptionElement, TcpOptionReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.iter
            .find_map(|item| item.and_then(|option| option.to_element()).transpose())
    }
}

impl core::iter::FusedIterator for TcpOptionElementsIter<'_> {}

impl core::fmt::Debug for TcpOptionElementsIter<'_> {
    fn fmt(&self, fmt: &mut core::fmt::Formatter) -> core::fmt::Result {
        let mut list = fmt.debug_list();
        for item in self.clone() {
            match item {
                Ok(element) => list.entry(&element),
                Err(err) => list.entry(&Err::<(), _>(err)),
            };
        }
        list.finish()
    }
}

#[cfg(test)]
mod test {
    use crate::{tcp_option::*, *};
    use alloc::{format, vec::Vec};

    #[test]
    fn debug_clone_eq_and_rest() {
        let options = TcpOptions::from([1, 99, 3, 42, 2, 3, 0, 3, 3, 7, 0, 0]);
        let mut iter = options.raw_iter();
        assert_eq!(KIND_NOOP, iter.next().unwrap().unwrap().kind());
        let mut elements = iter.elements();
        assert_eq!(elements, elements.clone());
        assert_eq!(
            "[Err(UnexpectedSize { option_id: 2, size: 3 }), WindowScale(7)]",
            format!("{elements:?}")
        );
        assert_eq!(&options.as_slice()[1..], elements.rest());
        assert_eq!(
            Some(Err(TcpOptionReadError::UnexpectedSize {
                option_id: 2,
                size: 3
            })),
            elements.next()
        );
        assert_eq!(&options.as_slice()[7..], elements.rest());
        assert_eq!(Some(Ok(TcpOptionElement::WindowScale(7))), elements.next());
        assert_eq!(None, elements.next());
        assert!(elements.rest().is_empty());
    }

    #[test]
    fn truncated_options() {
        for (kind, len) in [
            (KIND_MAXIMUM_SEGMENT_SIZE, 4),
            // Truncation takes precedence over a kind-specific length error.
            (KIND_MAXIMUM_SEGMENT_SIZE, 5),
            (3, 3),
            (4, 2),
            (5, 10),
            (5, 18),
            (5, 26),
            (5, 34),
            (8, 10),
            (99, 40),
        ] {
            let mut bytes = [0; 40];
            bytes[..2].copy_from_slice(&[kind, len]);
            for actual_len in 1..usize::from(len) {
                let mut iter = TcpOptionsIterator::from_slice(&bytes[..actual_len]).elements();
                assert_eq!(
                    Some(Err(TcpOptionReadError::UnexpectedEndOfSlice {
                        option_id: kind,
                        expected_len: if actual_len == 1 { 2 } else { len },
                        actual_len,
                    })),
                    iter.next()
                );
                assert_eq!(None, iter.next());
                assert!(iter.rest().is_empty());
            }
        }
    }

    #[test]
    fn invalid_lengths() {
        for kind in [KIND_SELECTIVE_ACK_PERMITTED, 99] {
            for len in [0, 1] {
                let bytes = [kind, len, KIND_NOOP];
                let mut iter = TcpOptionsIterator::from_slice(&bytes).elements();
                assert_eq!(
                    Some(Err(TcpOptionReadError::UnexpectedSize {
                        option_id: kind,
                        size: len
                    })),
                    iter.next()
                );
                assert_eq!(None, iter.next());
            }
        }
        for (kind, lengths) in [
            (KIND_MAXIMUM_SEGMENT_SIZE, &[3, 5][..]),
            (KIND_WINDOW_SCALE, &[2, 4]),
            (KIND_SELECTIVE_ACK_PERMITTED, &[3]),
            (KIND_SELECTIVE_ACK, &[2, 9, 11, 17, 19, 25, 27, 33, 35]),
            (KIND_TIMESTAMP, &[9, 11]),
        ] {
            for &size in lengths {
                let mut bytes = [0; 36];
                bytes[..2].copy_from_slice(&[kind, size]);
                bytes[usize::from(size)] = KIND_NOOP;
                let mut iter = TcpOptionsIterator::from_slice(&bytes).elements();
                assert_eq!(
                    Some(Err(TcpOptionReadError::UnexpectedSize {
                        option_id: kind,
                        size
                    })),
                    iter.next()
                );
                assert_eq!(Some(Ok(TcpOptionElement::Noop)), iter.next());
                assert_eq!(None, iter.next());
            }
        }
    }

    #[test]
    fn decode_all_elements() {
        use TcpOptionElement::*;
        let elements = [
            Noop,
            MaximumSegmentSize(1460),
            WindowScale(7),
            SelectiveAcknowledgementPermitted,
            SelectiveAcknowledgement((10, 11), [None, None, None]),
            SelectiveAcknowledgement((12, 13), [Some((14, 15)), None, None]),
            SelectiveAcknowledgement((16, 17), [Some((18, 19)), Some((20, 21)), None]),
            SelectiveAcknowledgement((22, 23), [Some((24, 25)), Some((26, 27)), Some((28, 29))]),
            Timestamp(0x12345678, 0xabcdef01),
        ];
        for element in &elements {
            let options = TcpOptions::try_from_elements(core::slice::from_ref(element)).unwrap();
            assert_eq!(
                options
                    .elements_iter()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
                core::slice::from_ref(element)
            );
        }
    }
}
