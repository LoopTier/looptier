//! Handler for `lptr point self`.

use lptr::i18n;
use lptr_ipc::SelfInfo;

/// Print the self-info fields to stdout.
///
/// All labels come from the message catalog.
pub fn print_self_info(info: &SelfInfo) {
    let cap_text = if info.capabilities.is_empty() {
        i18n::capabilities_none().to_string()
    } else {
        info.capabilities.join(", ")
    };

    println!("{}:  {}", i18n::label_point_id(), info.device_id);
    println!("{}:  {}", i18n::label_name(), info.display_name);
    println!("{}:  {}", i18n::label_public_key(), info.public_key);
    println!(
        "{}:  {}",
        i18n::label_can_control(),
        i18n::format_bool(info.can_control)
    );
    println!(
        "{}:  {}",
        i18n::label_can_be_controlled(),
        i18n::format_bool(info.can_be_controlled)
    );
    println!("{}:  {}", i18n::label_capabilities(), cap_text);
}
