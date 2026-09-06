//! Handler for `lptr point self`.

use lptr::i18n::Catalog;
use lptr_ipc::SelfInfo;

/// Print the self-info fields to stdout.
///
/// All labels come from the message catalog.
pub fn print_self_info(cat: &Catalog, info: &SelfInfo) {
    let cap_text = if info.capabilities.is_empty() {
        cat.capabilities_none()
    } else {
        info.capabilities.join(", ")
    };

    println!("{}:  {}", cat.label_point_id(), info.device_id);
    println!("{}:  {}", cat.label_name(), info.display_name);
    println!("{}:  {}", cat.label_public_key(), info.public_key);
    println!(
        "{}:  {}",
        cat.label_key_residency(),
        cat.residency_word(&info.key_residency)
    );
    println!(
        "{}:  {}",
        cat.label_can_control(),
        cat.format_bool(info.can_control)
    );
    println!(
        "{}:  {}",
        cat.label_can_be_controlled(),
        cat.format_bool(info.can_be_controlled)
    );
    println!("{}:  {}", cat.label_capabilities(), cap_text);
}
