use crate::*;

/// Iterates over all TCP options (known & unknown kinds) as zero-copy
/// [`TcpOptionSlice`]s.
///
/// Each option is returned with its original bytes, even if its kind is
/// unknown. Use [`elements()`](Self::elements) to decode supported options.
///
/// No-operation options are returned. The end of option list marker and
/// any bytes after it are omitted. A missing length octet, a length
/// below two or a truncated option yields one error and
/// ends iteration. Lengths specific to a kind are checked only when decoding
/// with [`TcpOptionSlice::to_element`] or [`elements()`](Self::elements).
///
/// ```
/// use etherparse::{tcp_option::*, TcpOptionsIterator};
///
/// let options = [
///     KIND_MAXIMUM_SEGMENT_SIZE, 4, 0x05, 0xb4,
///     KIND_FAST_OPEN_COOKIE, 6, 1, 2, 3, 4,
///     KIND_WINDOW_SCALE, 3, 7,
///     KIND_END,
/// ];
/// let kinds: Vec<u8> = TcpOptionsIterator::from_slice(&options)
///     .map(|o| o.unwrap().kind())
///     .collect();
/// assert_eq!(kinds, [KIND_MAXIMUM_SEGMENT_SIZE, KIND_FAST_OPEN_COOKIE, KIND_WINDOW_SCALE]);
/// ```
#[derive(Clone, Eq, PartialEq)]
pub struct TcpOptionsIterator<'a> {
    options: &'a [u8],
}

impl<'a> TcpOptionsIterator<'a> {
    /// Creates an iterator from a slice containing encoded TCP options.
    #[inline]
    pub fn from_slice(options: &'a [u8]) -> TcpOptionsIterator<'a> {
        TcpOptionsIterator { options }
    }

    /// Returns the bytes not yet processed by the iterator.
    /// After the end marker or a framing error this slice is empty.
    #[inline]
    pub fn rest(&self) -> &'a [u8] {
        self.options
    }

    /// Decodes the remaining options, skipping kinds that have no
    /// [`TcpOptionElement`] representation.
    ///
    /// A supported option with an incorrect but in-bounds length yields
    /// an error and iteration can continue. Errors from the underlying
    /// [`TcpOptionsIterator`] end iteration.
    ///
    /// ```
    /// use etherparse::{tcp_option::*, TcpOptionElement, TcpOptionsIterator};
    ///
    /// let options = [KIND_FAST_OPEN_COOKIE, 2, KIND_MAXIMUM_SEGMENT_SIZE, 4, 5, 180];
    /// let mut iter = TcpOptionsIterator::from_slice(&options).elements();
    /// assert_eq!(Some(Ok(TcpOptionElement::MaximumSegmentSize(1460))), iter.next());
    /// assert_eq!(None, iter.next());
    /// ```
    #[inline]
    pub fn elements(self) -> TcpOptionElementsIter<'a> {
        TcpOptionElementsIter { iter: self }
    }
}

impl<'a> Iterator for TcpOptionsIterator<'a> {
    type Item = Result<TcpOptionSlice<'a>, TcpOptionReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        match TcpOptionSlice::from_slice(self.options).transpose()? {
            Ok((option, _)) if option.kind() == tcp_option::KIND_END => {
                self.options = &[];
                None
            }
            Ok((option, rest)) => {
                self.options = rest;
                Some(Ok(option))
            }
            Err(err) => {
                self.options = &[];
                Some(Err(err))
            }
        }
    }
}

impl core::iter::FusedIterator for TcpOptionsIterator<'_> {}

impl core::fmt::Debug for TcpOptionsIterator<'_> {
    fn fmt(&self, fmt: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
        let mut list = fmt.debug_list();
        for item in self.clone() {
            match item {
                Ok(option) => match option.to_element() {
                    Ok(Some(element)) => list.entry(&element),
                    Ok(None) => list.entry(&format_args!("Unknown({option})")),
                    Err(err) => list.entry(&Err::<(), _>(err)),
                },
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
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn arbitrary_options(bytes in proptest::collection::vec(any::<u8>(), 0..=40)) {
            let mut iter = TcpOptionsIterator::from_slice(&bytes);
            let mut elements = iter.clone().elements();
            let mut rest = bytes.as_slice();
            while let Some(item) = iter.next() {
                match item {
                    Ok(option) => {
                        prop_assert_ne!(option.kind(), KIND_END);
                        prop_assert!(option.len() > 0);
                        prop_assert_eq!(option.slice(), &rest[..option.len()]);
                        rest = &rest[option.len()..];
                        prop_assert_eq!(iter.rest(), rest);
                        match option.to_element() {
                            Ok(Some(element)) => prop_assert_eq!(elements.next(), Some(Ok(element))),
                            Ok(None) => continue,
                            Err(err) => prop_assert_eq!(elements.next(), Some(Err(err))),
                        }
                        prop_assert_eq!(elements.rest(), rest);
                    }
                    Err(err) => {
                        prop_assert_eq!(elements.next(), Some(Err(err)));
                        prop_assert_eq!(iter.next(), None);
                        break;
                    }
                }
            }
            prop_assert!(iter.rest().is_empty());
            prop_assert_eq!(iter.next(), None);
            prop_assert_eq!(elements.next(), None);
            prop_assert!(elements.rest().is_empty());
            prop_assert_eq!(elements.next(), None);
        }

        #[test]
        fn unknown_before_mss(kind in 9u8..=255, data in proptest::collection::vec(any::<u8>(), 0..=34)) {
            let mut bytes = alloc::vec![kind, (2 + data.len()) as u8];
            bytes.extend_from_slice(&data);
            bytes.extend_from_slice(&[KIND_MAXIMUM_SEGMENT_SIZE, 4, 0x05, 0xb4]);
            let options = TcpOptions::try_from_slice(&bytes).unwrap();
            let mut iter = options.raw_iter();
            let unknown = iter.next().unwrap().unwrap();
            prop_assert_eq!(unknown.kind(), kind);
            prop_assert_eq!(unknown.data(), data.as_slice());
            prop_assert_eq!(iter.rest(), &options.as_slice()[data.len() + 2..]);
            let mut elements = options.elements_iter();
            prop_assert_eq!(elements.next(), Some(Ok(TcpOptionElement::MaximumSegmentSize(1460))));
            prop_assert_eq!(elements.next(), None);
            prop_assert!(elements.rest().is_empty());
        }
    }

    fn collect(options: &[u8]) -> Vec<Result<(u8, &[u8]), TcpOptionReadError>> {
        TcpOptionsIterator::from_slice(options)
            .map(|r| r.map(|o| (o.kind(), o.data())))
            .collect()
    }

    #[test]
    #[rustfmt::skip]
    fn next_known_and_unknown() {
        let options = [
            KIND_MAXIMUM_SEGMENT_SIZE, 4, 0x05, 0xb4,
            KIND_FAST_OPEN_COOKIE, 6, 1, 2, 3, 4,
            KIND_NOOP,
            KIND_WINDOW_SCALE, 3, 7,
            KIND_MULTIPATH, 4, 0x00, 0x81,
            99, 2,
            KIND_SELECTIVE_ACK_PERMITTED, 2,
        ];
        assert_eq!(
            collect(&options),
            [
                Ok((KIND_MAXIMUM_SEGMENT_SIZE, &[0x05, 0xb4][..])),
                Ok((KIND_FAST_OPEN_COOKIE, &[1, 2, 3, 4][..])),
                Ok((KIND_NOOP, &[][..])),
                Ok((KIND_WINDOW_SCALE, &[7][..])),
                Ok((KIND_MULTIPATH, &[0x00, 0x81][..])),
                Ok((99, &[][..])),
                Ok((KIND_SELECTIVE_ACK_PERMITTED, &[][..])),
            ]
        );
    }

    #[test]
    fn next_stops_at_end() {
        let mut it = TcpOptionsIterator::from_slice(&[KIND_NOOP, KIND_END, KIND_NOOP]);
        assert_eq!(KIND_NOOP, it.next().unwrap().unwrap().kind());
        assert_eq!(None, it.next());
        assert!(it.rest().is_empty());
        assert_eq!(None, it.next());
    }

    #[test]
    fn next_empty() {
        assert!(collect(&[]).is_empty());
    }

    #[test]
    fn next_errors_stop_iteration() {
        use TcpOptionReadError::*;
        assert_eq!(
            collect(&[KIND_NOOP, 99, 0, KIND_NOOP]),
            [
                Ok((KIND_NOOP, &[][..])),
                Err(UnexpectedSize {
                    option_id: 99,
                    size: 0
                }),
            ]
        );
        assert_eq!(
            collect(&[KIND_NOOP, KIND_MULTIPATH]),
            [
                Ok((KIND_NOOP, &[][..])),
                Err(UnexpectedEndOfSlice {
                    option_id: KIND_MULTIPATH,
                    expected_len: 2,
                    actual_len: 1
                }),
            ]
        );
        let mut it = TcpOptionsIterator::from_slice(&[KIND_FAST_OPEN_COOKIE, 10, 1, 2]);
        assert_eq!(
            Some(Err(UnexpectedEndOfSlice {
                option_id: KIND_FAST_OPEN_COOKIE,
                expected_len: 10,
                actual_len: 4
            })),
            it.next()
        );
        assert!(it.rest().is_empty());
        assert_eq!(None, it.next());
    }

    #[test]
    fn known_kind_with_unexpected_size_is_returned_raw() {
        let mut it = TcpOptionsIterator::from_slice(&[
            KIND_MAXIMUM_SEGMENT_SIZE,
            3,
            0,
            KIND_WINDOW_SCALE,
            3,
            7,
        ]);
        let mss = it.next().unwrap().unwrap();
        assert_eq!(
            Err(TcpOptionReadError::UnexpectedSize {
                option_id: KIND_MAXIMUM_SEGMENT_SIZE,
                size: 3
            }),
            mss.to_element()
        );
        assert_eq!(
            Ok(Some(TcpOptionElement::WindowScale(7))),
            it.next().unwrap().unwrap().to_element()
        );
    }

    #[test]
    fn from_slice_and_rest() {
        let buffer = [KIND_NOOP, KIND_NOOP, KIND_MAXIMUM_SEGMENT_SIZE, 4];
        let mut it = TcpOptionsIterator::from_slice(&buffer);
        assert_eq!(it.rest(), &buffer[..]);
        it.next();
        assert_eq!(it.rest(), &buffer[1..]);
    }

    #[test]
    fn debug_clone_eq() {
        let it = TcpOptionsIterator::from_slice(&[KIND_NOOP, 99, 0]);
        assert_eq!(it, it.clone());
        assert_eq!(
            "[Noop, Err(UnexpectedSize { option_id: 99, size: 0 })]",
            format!("{:?}", it)
        );
    }

    #[test]
    fn debug_unknown_and_malformed() {
        let options = TcpOptions::from([1, 99, 3, 42, 2, 3, 0, 3, 3, 7, 0, 0]);
        let mut iter = options.raw_iter();
        let expected = "[Noop, Unknown(kind=99 len=3 data=0x2a), Err(UnexpectedSize { option_id: 2, size: 3 }), WindowScale(7)]";
        assert_eq!(expected, format!("{iter:?}"));
        assert_eq!(expected, format!("{options:?}"));
        let header = TcpHeader {
            options: options.clone(),
            ..Default::default()
        };
        assert!(format!("{header:?}").contains(expected));
        assert_eq!(KIND_NOOP, iter.next().unwrap().unwrap().kind());
    }

    #[test]
    fn borrowed_options() {
        let mut header = TcpHeader::default();
        header.set_options_raw(&[34, 2, 2, 4, 5, 180]).unwrap();
        let bytes = header.to_bytes();
        // The options borrow the packet independently of either wrapper.
        let from_header = TcpHeaderSlice::from_slice(&bytes)
            .unwrap()
            .options_iterator();
        let from_segment = TcpSlice::from_slice(&bytes).unwrap().options_iterator();
        for iter in [from_header, from_segment, header.options_iterator()] {
            assert_eq!(iter.clone().next().unwrap().unwrap().slice(), &[34, 2]);
            assert_eq!(
                iter.elements().collect::<Result<Vec<_>, _>>().unwrap(),
                [TcpOptionElement::MaximumSegmentSize(1460)]
            );
        }
    }
}
