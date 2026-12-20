use std::path::PathBuf;

#[cfg(windows)]
pub mod hello;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

pub struct Confinement {
    pub state: PathBuf,
    pub data_root: Option<PathBuf>,
    pub config: PathBuf,
    pub carried_from: Vec<PathBuf>,
    pub required: bool,
    pub envelope: bool,
}

#[derive(Debug, Default)]
pub struct Applied {
    pub notes: Vec<String>,
}

pub fn confine(plan: &Confinement) -> Result<Applied, String> {
    #[cfg(target_os = "linux")]
    return linux::confine(plan);
    #[cfg(target_os = "macos")]
    return macos::confine(plan);
    #[cfg(windows)]
    return windows::confine(plan);
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        if plan.required {
            return Err("no confinement recipe for this OS".into());
        }
        Ok(Applied {
            notes: vec!["no confinement recipe for this OS".into()],
        })
    }
}
