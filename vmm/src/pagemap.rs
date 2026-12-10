// Copyright © 2026 Contributors to the Cloud Hypervisor project
//
// SPDX-License-Identifier: Apache-2.0
//

//! Reads `/proc/self/pagemap` to find the pages of a private mapping that the
//! process has its own copy of: in a file mapping, the pages that no longer
//! read from the file, and in an anonymous mapping, the pages that were
//! populated, where the others read as zeros.

use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::sync::OnceLock;

use log::warn;
use vm_allocator::page_size::get_page_size;

const PRESENT: u64 = 1 << 63;
const SWAPPED: u64 = 1 << 62;
const FILE_PAGE: u64 = 1 << 61;
const ENTRY_SIZE: u64 = 8;
const CHUNK_PAGES: u64 = 1 << 17;

pub(crate) struct PageMap {
    file: File,
}

impl PageMap {
    /// Returns the pagemap of this process, which the first call opens.
    /// Landlock denies opening it, so the first call has to come before
    /// Landlock restricts the calling thread. An open that fails is not
    /// retried: `None` then holds for the life of the process.
    pub(crate) fn get() -> Option<&'static Self> {
        static PAGEMAP: OnceLock<Option<PageMap>> = OnceLock::new();
        PAGEMAP
            .get_or_init(|| {
                File::open("/proc/self/pagemap")
                    .inspect_err(|e| {
                        warn!("Snapshots will write all private guest memory: {e}");
                    })
                    .ok()
                    .map(|file| Self { file })
            })
            .as_ref()
    }

    /// Returns the private copies in `[addr, addr + len)` as byte ranges
    /// relative to `addr`. Private pages spaced by `merge_gap` pages or less
    /// come back as one range.
    pub(crate) fn private_ranges(
        &self,
        addr: u64,
        len: u64,
        merge_gap: u64,
    ) -> io::Result<Vec<Range<u64>>> {
        let page_size = get_page_size();
        let first_page = addr / page_size;
        let pages = len / page_size;
        let mut ranges: Vec<Range<u64>> = Vec::new();
        let mut buf = vec![0u8; (CHUNK_PAGES * ENTRY_SIZE) as usize];
        let mut page: u64 = 0;
        while page < pages {
            let count = (pages - page).min(CHUNK_PAGES);
            let entries = &mut buf[..(count * ENTRY_SIZE) as usize];
            self.file
                .read_exact_at(entries, (first_page + page) * ENTRY_SIZE)?;
            for (i, entry) in entries.as_chunks::<8>().0.iter().enumerate() {
                if !is_private(u64::from_ne_bytes(*entry)) {
                    continue;
                }
                let index = page + i as u64;
                match ranges.last_mut() {
                    Some(last) if index - last.end <= merge_gap => last.end = index + 1,
                    _ => ranges.push(index..index + 1),
                }
            }
            page += count;
        }
        for range in &mut ranges {
            range.start *= page_size;
            range.end *= page_size;
        }
        Ok(ranges)
    }
}

// A present or swapped page without the file bit no longer reads from the
// file, or from the huge zero page in an anonymous mapping.
fn is_private(entry: u64) -> bool {
    entry & (PRESENT | SWAPPED) != 0 && entry & FILE_PAGE == 0
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use vm_memory::guest_memory::FileOffset;
    use vm_memory::{Bytes, MmapRegion, VolatileMemory};

    use super::*;

    #[test]
    fn private_ranges_reports_written_pages_only() {
        let page = get_page_size() as usize;
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&vec![1u8; 32 * page]).unwrap();
        let region = MmapRegion::<()>::build(
            Some(FileOffset::new(file, 0)),
            32 * page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE,
        )
        .unwrap();
        let memory = region.as_volatile_slice();
        for index in [1, 2, 6, 20, 31] {
            memory.write_obj(0xee_u8, index * page).unwrap();
        }
        assert_eq!(memory.read_obj::<u8>(3 * page).unwrap(), 1);
        // SAFETY: the page lies inside the mapping that `region` owns.
        let ret = unsafe {
            libc::madvise(
                region.as_ptr().add(31 * page).cast(),
                page,
                libc::MADV_DONTNEED,
            )
        };
        assert_eq!(ret, 0);
        assert_eq!(memory.read_obj::<u8>(31 * page).unwrap(), 1);

        let page = page as u64;
        let pagemap = PageMap::get().unwrap();
        assert_eq!(
            pagemap
                .private_ranges(region.as_ptr() as u64, 32 * page, 8)
                .unwrap(),
            vec![page..7 * page, 20 * page..21 * page]
        );
        assert_eq!(
            pagemap
                .private_ranges(region.as_ptr() as u64, 32 * page, 0)
                .unwrap(),
            vec![page..3 * page, 6 * page..7 * page, 20 * page..21 * page]
        );
    }
}
