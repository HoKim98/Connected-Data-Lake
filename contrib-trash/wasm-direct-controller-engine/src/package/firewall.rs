//! The elevated resident registers the inbound allow rule of a successor that
//! runs from its staged package, so its first listen opens no Windows
//! Firewall window.
//!
//! 교시: "사용자 입장에선 컨트롤러 설치 때 자동 업데이트에 동의한 것으로
//! 간주하여, 사용자 입장에서 그 어떠한 창도 띄우지 않아야 한다."
//! 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
//! 제공하는 것에 동의한 것이다."

use super::{
    consts,
    task::{Com, Interface, Object, Text, Unknown, check},
};
use core::{ffi::c_void, ptr::null_mut};
use wasm_direct_core::{error::Error, result::Result};

// INetFwPolicy2: the profile, enablement, interface, inbound, notification
// and unicast members precede the rule collection accessor.
#[repr(C)]
struct Policy {
    base: Unknown,
    _dispatch: [*const c_void; consts::DISPATCH_METHODS],
    _policy: [*const c_void; consts::POLICY_METHODS_BEFORE_RULES],
    get_rules: unsafe extern "system" fn(Object, *mut Object) -> i32,
}

// INetFwRules: the count accessor precedes Add and Remove.
#[repr(C)]
struct Rules {
    base: Unknown,
    _dispatch: [*const c_void; consts::DISPATCH_METHODS],
    _count: *const c_void,
    add: unsafe extern "system" fn(Object, Object) -> i32,
    remove: unsafe extern "system" fn(Object, *const u16) -> i32,
}

// INetFwRule: every property holds its getter and then its setter in
// declaration order.
#[repr(C)]
struct Rule {
    base: Unknown,
    _dispatch: [*const c_void; consts::DISPATCH_METHODS],
    _name: *const c_void,
    put_name: unsafe extern "system" fn(Object, *const u16) -> i32,
    _application: [*const c_void; consts::RULE_METHODS_BEFORE_APPLICATION],
    put_application_name: unsafe extern "system" fn(Object, *const u16) -> i32,
    _local_addresses:
        [*const c_void; consts::RULE_METHODS_BEFORE_LOCAL_ADDRESSES],
    put_local_addresses: unsafe extern "system" fn(Object, *const u16) -> i32,
    _direction: [*const c_void; consts::RULE_METHODS_BEFORE_DIRECTION],
    put_direction: unsafe extern "system" fn(Object, i32) -> i32,
    _enabled: [*const c_void; consts::RULE_METHODS_BEFORE_ENABLED],
    put_enabled: unsafe extern "system" fn(Object, i16) -> i32,
    _action: [*const c_void; consts::RULE_METHODS_BEFORE_ACTION],
    put_action: unsafe extern "system" fn(Object, i32) -> i32,
}

// 교시: "사용자 입장에서 그 어떠한 창도 띄우지 않아야 한다." Each installed
// version owns one named rule for its program path. A repeated installation
// of the same version replaces that rule.
pub fn allow(name: &str, program: &str) -> Result<()> {
    let _com = Com::open()?;
    let policy = Interface::create(
        &consts::FIREWALL_POLICY_CLSID,
        &consts::FIREWALL_POLICY_IID,
    )?;
    let mut rules = null_mut();
    check(unsafe {
        (policy.table::<Policy>().get_rules)(policy.0, &mut rules)
    })?;
    let rules = Interface::owned(rules)?;
    let name = Text::new(name)?;
    match unsafe { (rules.table::<Rules>().remove)(rules.0, name.0) } {
        status if status >= 0 => {}
        status if status == consts::FIREWALL_RULE_NOT_FOUND => {}
        status => return Err(Error::from_raw_os_error(status)),
    }
    let rule = Interface::create(
        &consts::FIREWALL_RULE_CLSID,
        &consts::FIREWALL_RULE_IID,
    )?;
    let program = Text::new(program)?;
    let table = unsafe { rule.table::<Rule>() };
    check(unsafe { (table.put_name)(rule.0, name.0) })?;
    check(unsafe { (table.put_application_name)(rule.0, program.0) })?;
    check(unsafe { (table.put_direction)(rule.0, consts::FIREWALL_INBOUND) })?;
    check(unsafe { (table.put_action)(rule.0, consts::FIREWALL_ALLOW) })?;
    check(unsafe { (table.put_enabled)(rule.0, consts::VARIANT_TRUE) })?;
    check(unsafe { (rules.table::<Rules>().add)(rules.0, rule.0) })
}

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능
// VPN 을 뚫어 사용하라고 했다." Each tunnel owns one named rule for its
// tunnel address, so every protocol of every program, ICMP included, reaches
// the machine through the tunnel. A repeated tunnel of the same identity
// replaces that rule.
pub fn allow_address(name: &str, address: &str) -> Result<()> {
    let _com = Com::open()?;
    let policy = Interface::create(
        &consts::FIREWALL_POLICY_CLSID,
        &consts::FIREWALL_POLICY_IID,
    )?;
    let mut rules = null_mut();
    check(unsafe {
        (policy.table::<Policy>().get_rules)(policy.0, &mut rules)
    })?;
    let rules = Interface::owned(rules)?;
    let name = Text::new(name)?;
    match unsafe { (rules.table::<Rules>().remove)(rules.0, name.0) } {
        status if status >= 0 => {}
        status if status == consts::FIREWALL_RULE_NOT_FOUND => {}
        status => return Err(Error::from_raw_os_error(status)),
    }
    let rule = Interface::create(
        &consts::FIREWALL_RULE_CLSID,
        &consts::FIREWALL_RULE_IID,
    )?;
    let address = Text::new(address)?;
    let table = unsafe { rule.table::<Rule>() };
    check(unsafe { (table.put_name)(rule.0, name.0) })?;
    check(unsafe { (table.put_local_addresses)(rule.0, address.0) })?;
    check(unsafe { (table.put_direction)(rule.0, consts::FIREWALL_INBOUND) })?;
    check(unsafe { (table.put_action)(rule.0, consts::FIREWALL_ALLOW) })?;
    check(unsafe { (table.put_enabled)(rule.0, consts::VARIANT_TRUE) })?;
    check(unsafe { (rules.table::<Rules>().add)(rules.0, rule.0) })
}

// 교시: "사용자 입장에서 그 어떠한 창도 띄우지 않아야 한다." A registered or
// removed version owns no rule of its own; Windows keeps the package's
// manifest rules.
pub fn remove(name: &str) -> Result<()> {
    let _com = Com::open()?;
    let policy = Interface::create(
        &consts::FIREWALL_POLICY_CLSID,
        &consts::FIREWALL_POLICY_IID,
    )?;
    let mut rules = null_mut();
    check(unsafe {
        (policy.table::<Policy>().get_rules)(policy.0, &mut rules)
    })?;
    let rules = Interface::owned(rules)?;
    let name = Text::new(name)?;
    match unsafe { (rules.table::<Rules>().remove)(rules.0, name.0) } {
        status if status >= 0 => Ok(()),
        status if status == consts::FIREWALL_RULE_NOT_FOUND => Ok(()),
        status => Err(Error::from_raw_os_error(status)),
    }
}
