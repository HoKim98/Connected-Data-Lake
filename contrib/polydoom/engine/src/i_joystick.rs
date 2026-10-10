use crate::consts::i_joystick::NUM_VIRTUAL_BUTTONS;

/// The joystick configuration variables at their built-in defaults.
#[expect(
    dead_code,
    reason = "the fields carry every joystick config variable at its built-in default"
)]
pub struct IJoystickState {
    usejoystick: i32,
    joystick_index: i32,
    joystick_x_axis: i32,
    joystick_x_invert: i32,
    joystick_y_axis: i32,
    joystick_y_invert: i32,
    joystick_strafe_axis: i32,
    joystick_strafe_invert: i32,
    joystick_physical_buttons: [i32; NUM_VIRTUAL_BUTTONS],
}

impl Default for IJoystickState {
    fn default() -> Self {
        Self {
            usejoystick: 0,
            joystick_index: -1,
            joystick_x_axis: 0,
            joystick_x_invert: 0,
            joystick_y_axis: 1,
            joystick_y_invert: 0,
            joystick_strafe_axis: -1,
            joystick_strafe_invert: 0,
            joystick_physical_buttons: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        }
    }
}
