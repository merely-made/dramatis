use std::sync::mpsc;
use std::time::Duration;

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};

use crate::consent::{Mechanism, message};
use crate::core::Prompt;

pub struct Presence {
    pub deadline: Duration,
}

impl Default for Presence {
    fn default() -> Self {
        Self {
            deadline: custody_wire::limits::CONSENT,
        }
    }
}

impl Mechanism for Presence {
    fn present(&self, prompt: &Prompt) -> bool {
        authenticate(&message(&prompt.petition), self.deadline)
    }
}

pub fn available() -> bool {
    let context = unsafe { LAContext::new() };
    unsafe { context.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication) }.is_ok()
}

pub fn authenticate(reason: &str, deadline: Duration) -> bool {
    let policy = LAPolicy::DeviceOwnerAuthentication;
    let context = unsafe { LAContext::new() };
    if unsafe { context.canEvaluatePolicy_error(policy) }.is_err() {
        return false;
    }
    let (sender, receiver) = mpsc::channel::<bool>();
    let reply = RcBlock::new(move |success: Bool, _error: *mut NSError| {
        let _ = sender.send(success.as_bool());
    });
    let reason = NSString::from_str(reason);
    unsafe { context.evaluatePolicy_localizedReason_reply(policy, &reason, &reply) };
    let accepted = receiver.recv_timeout(deadline).unwrap_or(false);
    unsafe { context.invalidate() };
    accepted
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_presence_policy_can_be_queried_without_a_prompt() {
        eprintln!("deviceOwnerAuthentication evaluable here: {}", super::available());
    }
}
