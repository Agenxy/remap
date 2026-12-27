// SPDX-License-Identifier: GPL-3.0-or-later
//! Every installer and package names the manual pages it ships. Each list
//! must be exactly the pages `remap manpages` writes, or a new command breaks
//! packaging only at release time.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// The files that each carry their own list of the manual's pages.
const LISTS: [&str; 7] = [
    "tools/remap_native_package.py",
    "tools/remap_linux_install.py",
    "tests/python/test_native_package.py",
    "platforms/macos/Sources/RemapInstallKit/MacOSPortableProduct.swift",
    "platforms/macos/Sources/RemapPortableInstaller/PortableProductPreparer.swift",
    "crates/remap-linux-system/src/generation.rs",
    "crates/remap-linux-system/src/publications.rs",
];

/// Every quoted `remap….1` name in `text`.
fn quoted_pages(text: &str) -> BTreeSet<String> {
    text.split('"')
        .skip(1)
        .step_by(2)
        .filter(|word| word.starts_with("remap") && word.ends_with(".1"))
        .filter(|word| !word.contains(['/', ' ']))
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_shipped_page_list_matches_the_generated_manual() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::tempdir()?;
    let status = Command::new(env!("CARGO_BIN_EXE_remap"))
        .arg("manpages")
        .arg(directory.path())
        .output()?
        .status;
    assert!(status.success(), "remap manpages failed");
    let generated: BTreeSet<String> = std::fs::read_dir(directory.path())?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for list in LISTS {
        let named = quoted_pages(&std::fs::read_to_string(root.join(list))?);
        assert_eq!(
            named, generated,
            "{list} does not list exactly the generated manual pages"
        );
    }
    Ok(())
}
