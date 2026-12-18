//! Loading the dictionary this process decodes with.

use crate::error::Error;
use bite::Dictionary;
use log::{info, warn};
use std::path::PathBuf;
use std::sync::Arc;

/// The interfaces of the dictionary to decode with; the default is all.
#[derive(Debug, Clone, Default)]
pub struct Choice {
    /// Only these, if any are named.
    pub only: Vec<String>,
    /// All but these.
    pub without: Vec<String>,
}

impl Choice {
    fn is_all(&self) -> bool {
        self.only.is_empty() && self.without.is_empty()
    }

    /// Leaves in the dictionary the interfaces chosen. A name it does not
    /// have is an error: a misspelt one would decode too much or too little.
    fn apply(&self, dictionary: &mut Dictionary) -> Result<(), String> {
        for name in self.only.iter().chain(&self.without) {
            if dictionary.interface(name).is_none() {
                let names: Vec<&str> = dictionary
                    .interfaces()
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect();
                return Err(format!(
                    "no interface {name:?}; it has {}",
                    names.join(", ")
                ));
            }
        }
        dictionary.retain(|i| {
            (self.only.is_empty() || self.only.contains(&i.name)) && !self.without.contains(&i.name)
        });
        Ok(())
    }
}

/// Load the dictionary at `path`, or the one named by `BITE_DICT_PATH` (or the
/// older `FAAD_DICT_PATH`).
///
/// With no path from either place the result is `None` and packets are
/// published undecoded. A path that cannot be loaded is an error: a
/// misconfigured decoder should not start.
pub fn load(path: Option<PathBuf>, choice: &Choice) -> Result<Option<Arc<Dictionary>>, Error> {
    let Some(path) = path.or_else(bite::dict_path_from_env) else {
        if !choice.is_all() {
            return Err(Error::DictionaryChoice(format!(
                "--decode and --no-decode need one: pass --dictionary or set {}",
                bite::DICT_PATH_ENV
            )));
        }
        warn!(
            "no dictionary: pass --dictionary or set {}; packets will be published undecoded",
            bite::DICT_PATH_ENV
        );
        return Ok(None);
    };
    let mut dictionary = Dictionary::load(&path)?;
    for issue in dictionary.issues() {
        warn!("dictionary {}: {issue}", path.display());
    }
    let messages: usize = dictionary
        .interfaces()
        .iter()
        .map(|interface| interface.messages().len())
        .sum();
    info!(
        "dictionary {}: {} interfaces, {} messages",
        path.display(),
        dictionary.interfaces().len(),
        messages
    );
    if !choice.is_all() {
        choice
            .apply(&mut dictionary)
            .map_err(|e| Error::DictionaryChoice(format!("{}: {e}", path.display())))?;
        let names: Vec<&str> = dictionary
            .interfaces()
            .iter()
            .map(|i| i.name.as_str())
            .collect();
        match names[..] {
            [] => warn!("every interface of the dictionary is left out; nothing is decoded"),
            _ => info!("decoding only these interfaces: {}", names.join(", ")),
        }
    }
    Ok(Some(Arc::new(dictionary)))
}
