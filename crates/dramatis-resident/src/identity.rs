use dramatis::view::IdentitySurfaceSnapshot;

pub trait IdentityAuthority: Send + Sync + 'static {
    fn snapshot(&self) -> std::io::Result<IdentitySurfaceSnapshot>;

    fn apply_intent(&self, intent: &str, payload: &[u8]) -> Result<(), String>;
}

