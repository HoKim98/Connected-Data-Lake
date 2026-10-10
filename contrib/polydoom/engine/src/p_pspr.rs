use crate::d_items::WEAPONINFO;
use crate::d_mode::GameMode;
use crate::d_player::PlayerId;
use crate::d_player::PlayerState;
use crate::d_player::PowerType;
use crate::d_player::WeaponType;
use crate::d_player::{AmmoType, NUMAMMO};
use crate::d_player::{NUMPSPRITES, PSpriteNum};
use crate::d_ticcmd::BT_ATTACK;
use crate::g_game::GGameState;
use crate::game_state::GameState;
use crate::index::ToIndex;
use crate::info::StateId;
use crate::m_fixed::FRACUNIT;
use crate::m_fixed::Fixed;
use crate::m_fixed::fixed_mul;
use crate::m_random::p_random;
use crate::p_enemy::MELEERANGE;
use crate::p_enemy::MISSILERANGE;
use crate::p_enemy::noise_alert;
use crate::p_inter::damage_mobj;
use crate::p_map::aim_line_attack;
use crate::p_map::line_attack;
use crate::p_mobj::MobjFlags;
use crate::p_mobj::MobjId;
use crate::p_mobj::MobjType;
use crate::p_mobj::set_mobj_state;
use crate::p_mobj::spawn_mobj;
use crate::p_mobj::spawn_player_missile;

pub use crate::consts::p_pspr::DEH_BFG_CELLS_PER_SHOT;
use crate::p_mobj::StateAction;
use crate::p_mobj::{StateNum, statenum_from_raw};
use crate::r_main::point_to_angle2;
use crate::s_sound::SoundOrigin;
use crate::s_sound::s_start_sound;
use crate::sounds::SfxName;
use crate::tables::ANG90;
use crate::tables::ANG180;
use crate::tables::Angle;
use crate::tables::FINEANGLES;
use crate::tables::FINEMASK;
use crate::tables::fine_cosine;
use crate::tables::fine_sine;
pub fn set_psprite(
    state: &mut GameState,
    player_id: PlayerId,
    position: i32,
    mut stnum: StateNum,
) {
    let pos = position.idx();
    loop {
        if stnum as u64 == 0 {
            state.game.g_game.player_mut(player_id).psprites[pos].state = None;
            break;
        }
        let state_id = StateId(stnum as u32);
        let (tics, misc1, misc2, action) = {
            let st = state.assets.info.state_mut(state_id);
            (st.tics, st.misc1, st.misc2, st.action)
        };
        {
            let psp =
                &mut state.game.g_game.player_mut(player_id).psprites[pos];
            psp.state = Some(state_id);
            psp.tics = tics;
            if misc1 != 0 {
                psp.sx = Fixed::from_int(misc1);
                psp.sy = Fixed::from_int(misc2);
            }
        }
        if let StateAction::Weapon(f) = action {
            f(state, player_id, position);
            if state.game.g_game.player_mut(player_id).psprites[pos]
                .state
                .is_none()
            {
                break;
            }
        }
        let current = state.game.g_game.player_mut(player_id).psprites[pos]
            .state
            .expect("the loop stops when the action clears the state");
        stnum = state.assets.info.state_mut(current).nextstate;
        if state.game.g_game.player_mut(player_id).psprites[pos].tics != 0 {
            break;
        }
    }
}
#[derive(Default)]
pub struct PPsprState {
    pub bulletslope: Fixed,
}

pub fn bring_up_weapon(state: &mut GameState, player_id: PlayerId) {
    let player = player_id;
    let player_mo = state.game.g_game.players[player].mobj();

    if state.game.g_game.players[player].pendingweapon == WeaponType::Nochange {
        state.game.g_game.players[player].pendingweapon =
            state.game.g_game.players[player].readyweapon;
    }
    if state.game.g_game.players[player].pendingweapon == WeaponType::Chainsaw {
        s_start_sound(state, SoundOrigin::Mobj(player_mo), SfxName::Sawup);
    }
    let newstate: StateNum =
        WEAPONINFO[state.game.g_game.players[player].pendingweapon].upstate;
    state.game.g_game.players[player].pendingweapon = WeaponType::Nochange;
    state.game.g_game.players[player].psprites[PSpriteNum::Weapon as usize]
        .sy = 128 * FRACUNIT;
    set_psprite(state, player_id, PSpriteNum::Weapon as i32, newstate);
}
pub fn check_ammo(state: &mut GameState, player_id: PlayerId) -> bool {
    let player = player_id;

    let ammo: AmmoType =
        WEAPONINFO[state.game.g_game.players[player].readyweapon].ammo;
    let count: i32 =
        if state.game.g_game.players[player].readyweapon == WeaponType::Bfg {
            DEH_BFG_CELLS_PER_SHOT
        } else if state.game.g_game.players[player].readyweapon
            == WeaponType::Supershotgun
        {
            2
        } else {
            1
        };
    if ammo == AmmoType::Noammo
        || state.game.g_game.players[player].ammo[ammo] >= count
    {
        return true;
    }
    loop {
        if state.game.g_game.players[player].weaponowned[WeaponType::Plasma]
            && state.game.g_game.players[player].ammo[AmmoType::Cell] != 0
            && state.game.doomstat.gamemode != GameMode::Shareware
        {
            state.game.g_game.players[player].pendingweapon =
                WeaponType::Plasma;
        } else if state.game.g_game.players[player].weaponowned
            [WeaponType::Supershotgun]
            && state.game.g_game.players[player].ammo[AmmoType::Shell] > 2
            && state.game.doomstat.gamemode == GameMode::Commercial
        {
            state.game.g_game.players[player].pendingweapon =
                WeaponType::Supershotgun;
        } else if state.game.g_game.players[player].weaponowned
            [WeaponType::Chaingun]
            && state.game.g_game.players[player].ammo[AmmoType::Clip] != 0
        {
            state.game.g_game.players[player].pendingweapon =
                WeaponType::Chaingun;
        } else if state.game.g_game.players[player].weaponowned
            [WeaponType::Shotgun]
            && state.game.g_game.players[player].ammo[AmmoType::Shell] != 0
        {
            state.game.g_game.players[player].pendingweapon =
                WeaponType::Shotgun;
        } else if state.game.g_game.players[player].ammo[AmmoType::Clip] != 0 {
            state.game.g_game.players[player].pendingweapon =
                WeaponType::Pistol;
        } else if state.game.g_game.players[player].weaponowned
            [WeaponType::Chainsaw]
        {
            state.game.g_game.players[player].pendingweapon =
                WeaponType::Chainsaw;
        } else if state.game.g_game.players[player].weaponowned
            [WeaponType::Missile]
            && state.game.g_game.players[player].ammo[AmmoType::Misl] != 0
        {
            state.game.g_game.players[player].pendingweapon =
                WeaponType::Missile;
        } else if state.game.g_game.players[player].weaponowned[WeaponType::Bfg]
            && state.game.g_game.players[player].ammo[AmmoType::Cell] > 40
            && state.game.doomstat.gamemode != GameMode::Shareware
        {
            state.game.g_game.players[player].pendingweapon = WeaponType::Bfg;
        } else {
            state.game.g_game.players[player].pendingweapon = WeaponType::Fist;
        }
        if state.game.g_game.players[player].pendingweapon
            != WeaponType::Nochange
        {
            break;
        }
    }
    set_psprite(
        state,
        player_id,
        PSpriteNum::Weapon as i32,
        WEAPONINFO[state.game.g_game.players[player].readyweapon].downstate,
    );
    false
}
pub fn fire_weapon(state: &mut GameState, player_id: PlayerId) {
    let player = player_id;
    let player_mo = state.game.g_game.players[player].mobj();

    if !check_ammo(state, player_id) {
        return;
    }
    set_mobj_state(state, player_mo, StateNum::PlayAtk1);
    let newstate: StateNum =
        WEAPONINFO[state.game.g_game.players[player].readyweapon].atkstate;
    set_psprite(state, player_id, PSpriteNum::Weapon as i32, newstate);
    noise_alert(state, player_mo, player_mo);
}
pub fn drop_weapon(state: &mut GameState, player_id: PlayerId) {
    let player = player_id;
    set_psprite(
        state,
        player_id,
        PSpriteNum::Weapon as i32,
        WEAPONINFO[state.game.g_game.players[player].readyweapon].downstate,
    );
}
pub fn weapon_ready(state: &mut GameState, player: PlayerId, position: i32) {
    let player_mo = state.game.g_game.players[player].mobj();
    if state.world.p_mobj.mo(player_mo).state
        == Some(StateId(StateNum::PlayAtk1 as u32))
        || state.world.p_mobj.mo(player_mo).state
            == Some(StateId(StateNum::PlayAtk2 as u32))
    {
        set_mobj_state(state, player_mo, StateNum::Play);
    }
    if state.game.g_game.players[player].readyweapon == WeaponType::Chainsaw
        && state.game.g_game.players[player].psprites[position.idx()].state
            == Some(StateId(StateNum::Saw as u32))
    {
        s_start_sound(state, SoundOrigin::Mobj(player_mo), SfxName::Sawidl);
    }
    if state.game.g_game.players[player].pendingweapon != WeaponType::Nochange
        || state.game.g_game.players[player].health == 0
    {
        let newstate: StateNum =
            WEAPONINFO[state.game.g_game.players[player].readyweapon].downstate;
        set_psprite(state, player, PSpriteNum::Weapon as i32, newstate);
        return;
    }
    if state.game.g_game.players[player].cmd.buttons & BT_ATTACK != 0 {
        if !state.game.g_game.players[player].attackdown
            || state.game.g_game.players[player].readyweapon
                != WeaponType::Missile
                && state.game.g_game.players[player].readyweapon
                    != WeaponType::Bfg
        {
            state.game.g_game.players[player].attackdown = true;
            fire_weapon(state, player);
            return;
        }
    } else {
        state.game.g_game.players[player].attackdown = false;
    }
    let mut angle: i32 = (128 * state.world.p_tick.leveltime) & FINEMASK;
    state.game.g_game.players[player].psprites[position.idx()].sx = FRACUNIT
        + fixed_mul(
            state.game.g_game.players[player].bob,
            fine_cosine(angle.idx()),
        );
    angle &= FINEANGLES / 2 - 1;
    state.game.g_game.players[player].psprites[position.idx()].sy = 32
        * FRACUNIT
        + fixed_mul(
            state.game.g_game.players[player].bob,
            fine_sine(angle.idx()),
        );
}
pub fn re_fire(state: &mut GameState, player: PlayerId, _position: i32) {
    if state.game.g_game.players[player].cmd.buttons & BT_ATTACK != 0
        && state.game.g_game.players[player].pendingweapon
            == WeaponType::Nochange
        && state.game.g_game.players[player].health != 0
    {
        state.game.g_game.players[player].refire += 1;
        fire_weapon(state, player);
    } else {
        state.game.g_game.players[player].refire = 0;
        check_ammo(state, player);
    }
}
pub fn check_reload(
    state: &mut GameState,
    player_id: PlayerId,
    _position: i32,
) {
    check_ammo(state, player_id);
}
pub fn lower(state: &mut GameState, player: PlayerId, position: i32) {
    state.game.g_game.players[player].psprites[position.idx()].sy +=
        FRACUNIT * 6;
    if state.game.g_game.players[player].psprites[position.idx()].sy
        < 128 * FRACUNIT
    {
        return;
    }
    if state.game.g_game.players[player].playerstate == PlayerState::Dead {
        state.game.g_game.players[player].psprites[position.idx()].sy =
            128 * FRACUNIT;
        return;
    }
    if state.game.g_game.players[player].health == 0 {
        set_psprite(state, player, PSpriteNum::Weapon as i32, StateNum::Null);
        return;
    }
    state.game.g_game.players[player].readyweapon =
        state.game.g_game.players[player].pendingweapon;
    bring_up_weapon(state, player);
}
pub fn raise(state: &mut GameState, player: PlayerId, position: i32) {
    state.game.g_game.players[player].psprites[position.idx()].sy -=
        FRACUNIT * 6;
    if state.game.g_game.players[player].psprites[position.idx()].sy
        > 32 * FRACUNIT
    {
        return;
    }
    state.game.g_game.players[player].psprites[position.idx()].sy =
        32 * FRACUNIT;
    let newstate: StateNum =
        WEAPONINFO[state.game.g_game.players[player].readyweapon].readystate;
    set_psprite(state, player, PSpriteNum::Weapon as i32, newstate);
}
pub fn gun_flash(state: &mut GameState, player: PlayerId, _position: i32) {
    let player_mo = state.game.g_game.players[player].mobj();
    set_mobj_state(state, player_mo, StateNum::PlayAtk2);
    set_psprite(
        state,
        player,
        PSpriteNum::Flash as i32,
        WEAPONINFO[state.game.g_game.players[player].readyweapon].flashstate,
    );
}
pub fn punch(state: &mut GameState, player_id: PlayerId, _position: i32) {
    let player = player_id;
    let player_mo = state.game.g_game.players[player].mobj();

    let mut damage: i32 = (p_random(&mut state.world.m_random) % 10 + 1) << 1;
    if state.game.g_game.players[player].powers[PowerType::Strength] != 0 {
        damage *= 10;
    }
    let mut angle: Angle = state.world.p_mobj.mo(player_mo).angle;
    angle += Angle(
        ((p_random(&mut state.world.m_random)
            - p_random(&mut state.world.m_random))
            << 18)
            .cast_unsigned(),
    );
    let slope: Fixed =
        aim_line_attack(state, Some(player_mo), angle, MELEERANGE);
    line_attack(state, player_mo, angle, MELEERANGE, slope, damage);
    if let Some(linetarget) = state.world.p_map.linetarget {
        let linetarget = state.world.p_mobj.mo(linetarget);
        let (linetarget_x, linetarget_y) = (linetarget.x, linetarget.y);
        s_start_sound(state, SoundOrigin::Mobj(player_mo), SfxName::Punch);
        state.world.p_mobj.mo_mut(player_mo).angle = point_to_angle2(
            state.world.p_mobj.mo(player_mo).x,
            state.world.p_mobj.mo(player_mo).y,
            linetarget_x,
            linetarget_y,
        );
    }
}
pub fn saw(state: &mut GameState, player_id: PlayerId, _position: i32) {
    let player = player_id;
    let player_mo = state.game.g_game.players[player].mobj();

    let damage: i32 = 2 * (p_random(&mut state.world.m_random) % 10 + 1);
    let mut angle: Angle = state.world.p_mobj.mo(player_mo).angle;
    angle += Angle(
        ((p_random(&mut state.world.m_random)
            - p_random(&mut state.world.m_random))
            << 18)
            .cast_unsigned(),
    );
    let slope: Fixed =
        aim_line_attack(state, Some(player_mo), angle, MELEERANGE + Fixed(1));
    line_attack(
        state,
        player_mo,
        angle,
        MELEERANGE + Fixed(1),
        slope,
        damage,
    );
    if state.world.p_map.linetarget.is_none() {
        s_start_sound(state, SoundOrigin::Mobj(player_mo), SfxName::Sawful);
        return;
    }
    s_start_sound(state, SoundOrigin::Mobj(player_mo), SfxName::Sawhit);
    let linetarget = state.world.p_mobj.mo(state
        .world
        .p_map
        .linetarget
        .expect("the saw only swings at a target"));
    let (linetarget_x, linetarget_y) = (linetarget.x, linetarget.y);
    angle = point_to_angle2(
        state.world.p_mobj.mo(player_mo).x,
        state.world.p_mobj.mo(player_mo).y,
        linetarget_x,
        linetarget_y,
    );
    if (angle - state.world.p_mobj.mo(player_mo).angle) > ANG180 {
        if (angle - state.world.p_mobj.mo(player_mo).angle).to_signed()
            < -(ANG90.to_signed() / 20)
        {
            state.world.p_mobj.mo_mut(player_mo).angle = angle + (ANG90 / 21);
        } else {
            state.world.p_mobj.mo_mut(player_mo).angle =
                state.world.p_mobj.mo(player_mo).angle - (ANG90 / 20);
        }
    } else if (angle - state.world.p_mobj.mo(player_mo).angle) > ANG90 / 20 {
        state.world.p_mobj.mo_mut(player_mo).angle = angle - (ANG90 / 21);
    } else {
        state.world.p_mobj.mo_mut(player_mo).angle =
            state.world.p_mobj.mo(player_mo).angle + (ANG90 / 20);
    }
    state.world.p_mobj.mo_mut(player_mo).flags |= MobjFlags::JUSTATTACKED;
}
fn decrease_ammo(
    g_game: &mut GGameState,
    player: PlayerId,
    ammonum: usize,
    amount: i32,
) {
    let player = g_game.player_mut(player);
    if ammonum < NUMAMMO {
        player.ammo[ammonum] -= amount;
    } else {
        player.maxammo[ammonum - NUMAMMO] -= amount;
    }
}
pub fn fire_missile(state: &mut GameState, player: PlayerId, _position: i32) {
    let player_mo = state.game.g_game.players[player].mobj();
    let ammo_type =
        WEAPONINFO[state.game.g_game.players[player].readyweapon].ammo as usize;
    decrease_ammo(&mut state.game.g_game, player, ammo_type, 1);
    spawn_player_missile(state, player_mo, MobjType::Rocket);
}
pub fn fire_bfg(state: &mut GameState, player: PlayerId, _position: i32) {
    let player_mo = state.game.g_game.players[player].mobj();
    let ammo_type =
        WEAPONINFO[state.game.g_game.players[player].readyweapon].ammo as usize;
    decrease_ammo(
        &mut state.game.g_game,
        player,
        ammo_type,
        DEH_BFG_CELLS_PER_SHOT,
    );
    spawn_player_missile(state, player_mo, MobjType::Bfg);
}
pub fn fire_plasma(state: &mut GameState, player: PlayerId, _position: i32) {
    let player_mo = state.game.g_game.players[player].mobj();
    let ammo_type =
        WEAPONINFO[state.game.g_game.players[player].readyweapon].ammo as usize;
    decrease_ammo(&mut state.game.g_game, player, ammo_type, 1);
    let flashstate = statenum_from_raw(
        WEAPONINFO[state.game.g_game.players[player].readyweapon].flashstate
            as i32
            + (p_random(&mut state.world.m_random) & 1),
    );
    set_psprite(state, player, PSpriteNum::Flash as i32, flashstate);
    spawn_player_missile(state, player_mo, MobjType::Plasma);
}
pub fn bullet_slope(state: &mut GameState, mo: MobjId) {
    let mut an: Angle = state.world.p_mobj.mo(mo).angle;
    state.world.p_pspr.bulletslope =
        aim_line_attack(state, Some(mo), an, 16 * 64 * FRACUNIT);
    if state.world.p_map.linetarget.is_none() {
        an += Angle((1 << 26) as u32);
        state.world.p_pspr.bulletslope =
            aim_line_attack(state, Some(mo), an, 16 * 64 * FRACUNIT);
        if state.world.p_map.linetarget.is_none() {
            an -= Angle((2 << 26) as u32);
            state.world.p_pspr.bulletslope =
                aim_line_attack(state, Some(mo), an, 16 * 64 * FRACUNIT);
        }
    }
}
pub fn gun_shot(state: &mut GameState, mo: MobjId, accurate: bool) {
    let damage: i32 = 5 * (p_random(&mut state.world.m_random) % 3 + 1);
    let mut angle: Angle = state.world.p_mobj.mo(mo).angle;
    if !accurate {
        angle += Angle(
            ((p_random(&mut state.world.m_random)
                - p_random(&mut state.world.m_random))
                << 18)
                .cast_unsigned(),
        );
    }
    let bulletslope = state.world.p_pspr.bulletslope;
    line_attack(state, mo, angle, MISSILERANGE, bulletslope, damage);
}
pub fn fire_pistol(state: &mut GameState, player: PlayerId, _position: i32) {
    let player_mo = state.game.g_game.players[player].mobj();
    s_start_sound(state, SoundOrigin::Mobj(player_mo), SfxName::Pistol);
    set_mobj_state(state, player_mo, StateNum::PlayAtk2);
    let ammo_type =
        WEAPONINFO[state.game.g_game.players[player].readyweapon].ammo as usize;
    decrease_ammo(&mut state.game.g_game, player, ammo_type, 1);
    set_psprite(
        state,
        player,
        PSpriteNum::Flash as i32,
        WEAPONINFO[state.game.g_game.players[player].readyweapon].flashstate,
    );
    bullet_slope(state, player_mo);
    gun_shot(
        state,
        player_mo,
        state.game.g_game.players[player].refire == 0,
    );
}
pub fn fire_shotgun(state: &mut GameState, player: PlayerId, _position: i32) {
    let player_mo = state.game.g_game.players[player].mobj();
    s_start_sound(state, SoundOrigin::Mobj(player_mo), SfxName::Shotgn);
    set_mobj_state(state, player_mo, StateNum::PlayAtk2);
    let ammo_type =
        WEAPONINFO[state.game.g_game.players[player].readyweapon].ammo as usize;
    decrease_ammo(&mut state.game.g_game, player, ammo_type, 1);
    set_psprite(
        state,
        player,
        PSpriteNum::Flash as i32,
        WEAPONINFO[state.game.g_game.players[player].readyweapon].flashstate,
    );
    bullet_slope(state, player_mo);
    for _ in 0..7 {
        gun_shot(state, player_mo, false);
    }
}
pub fn fire_shotgun2(state: &mut GameState, player: PlayerId, _position: i32) {
    let player_mo = state.game.g_game.players[player].mobj();
    s_start_sound(state, SoundOrigin::Mobj(player_mo), SfxName::Dshtgn);
    set_mobj_state(state, player_mo, StateNum::PlayAtk2);
    let ammo_type =
        WEAPONINFO[state.game.g_game.players[player].readyweapon].ammo as usize;
    decrease_ammo(&mut state.game.g_game, player, ammo_type, 2);
    set_psprite(
        state,
        player,
        PSpriteNum::Flash as i32,
        WEAPONINFO[state.game.g_game.players[player].readyweapon].flashstate,
    );
    bullet_slope(state, player_mo);
    for _ in 0..20 {
        let damage: i32 = 5 * (p_random(&mut state.world.m_random) % 3 + 1);
        let mut angle: Angle = state.world.p_mobj.mo(player_mo).angle;
        angle += Angle(
            ((p_random(&mut state.world.m_random)
                - p_random(&mut state.world.m_random))
                << 19)
                .cast_unsigned(),
        );
        let slope = state.world.p_pspr.bulletslope
            + Fixed(
                ((p_random(&mut state.world.m_random))
                    - (p_random(&mut state.world.m_random)))
                    << 5,
            );
        line_attack(state, player_mo, angle, MISSILERANGE, slope, damage);
    }
}
pub fn fire_cgun(state: &mut GameState, player: PlayerId, position: i32) {
    let player_mo = state.game.g_game.players[player].mobj();
    s_start_sound(state, SoundOrigin::Mobj(player_mo), SfxName::Pistol);
    if state.game.g_game.players[player].ammo[WEAPONINFO
        [state.game.g_game.players[player].readyweapon]
        .ammo as usize]
        == 0
    {
        return;
    }
    set_mobj_state(state, player_mo, StateNum::PlayAtk2);
    let ammo_type =
        WEAPONINFO[state.game.g_game.players[player].readyweapon].ammo as usize;
    decrease_ammo(&mut state.game.g_game, player, ammo_type, 1);
    set_psprite(
        state,
        player,
        PSpriteNum::Flash as i32,
        statenum_from_raw(
            (WEAPONINFO[state.game.g_game.players[player].readyweapon]
                .flashstate as i64
                + i64::from(
                    state.game.g_game.players[player].psprites[position.idx()]
                        .state
                        .expect("the flash is set from a state in progress")
                        .0,
                )
                - StateNum::Chain1 as i64) as i32,
        ),
    );
    bullet_slope(state, player_mo);
    gun_shot(
        state,
        player_mo,
        state.game.g_game.players[player].refire == 0,
    );
}
pub fn light0(state: &mut GameState, player: PlayerId, _position: i32) {
    state.game.g_game.players[player].extralight = 0;
}
pub fn light1(state: &mut GameState, player: PlayerId, _position: i32) {
    state.game.g_game.players[player].extralight = 1;
}
pub fn light2(state: &mut GameState, player: PlayerId, _position: i32) {
    state.game.g_game.players[player].extralight = 2;
}
pub fn bfgspray(state: &mut GameState, id: MobjId) {
    let mo = id;
    let mo_target = state
        .world
        .p_mobj
        .mo(mo)
        .target
        .filter(|&target| state.world.p_mobj.is_live(target));
    for i in 0..40_u32 {
        let an: Angle =
            state.world.p_mobj.mo(mo).angle - ANG90 / 2 + ANG90 / 40 * i;
        aim_line_attack(state, mo_target, an, 16 * 64 * FRACUNIT);
        if let Some(linetarget) = state.world.p_map.linetarget {
            let (lx, ly, lz, lheight) = {
                let l = state.world.p_mobj.mo(linetarget);
                (l.x, l.y, l.z, l.height)
            };
            spawn_mobj(state, lx, ly, lz + (lheight >> 2), MobjType::Extrabfg);
            let mut damage: i32 = 0;
            for _ in 0..15_i32 {
                damage += (p_random(&mut state.world.m_random) & 7) + 1;
            }
            damage_mobj(state, linetarget, mo_target, mo_target, damage);
        }
    }
}
pub fn bfgsound(state: &mut GameState, player: PlayerId, _position: i32) {
    let player_mo = state.game.g_game.players[player].mobj();
    s_start_sound(state, SoundOrigin::Mobj(player_mo), SfxName::Bfg);
}
pub fn setup_psprites(state: &mut GameState, player_id: PlayerId) {
    let player = player_id;
    for psprite in state.game.g_game.players[player]
        .psprites
        .iter_mut()
        .take(NUMPSPRITES)
    {
        psprite.state = None;
    }
    state.game.g_game.players[player].pendingweapon =
        state.game.g_game.players[player].readyweapon;
    bring_up_weapon(state, player_id);
}
pub fn move_psprites(state: &mut GameState, player_id: PlayerId) {
    for i in 0..NUMPSPRITES {
        let psp_state =
            state.game.g_game.player_mut(player_id).psprites[i].state;
        if let Some(psp_state) = psp_state.filter(|_| {
            state.game.g_game.player_mut(player_id).psprites[i].tics != -1
        }) {
            let psp = &mut state.game.g_game.player_mut(player_id).psprites[i];
            psp.tics -= 1;
            if psp.tics == 0 {
                let nextstate =
                    state.assets.info.state_mut(psp_state).nextstate;
                set_psprite(state, player_id, i as i32, nextstate);
            }
        }
    }
    let player = state.game.g_game.player_mut(player_id);
    player.psprites[PSpriteNum::Flash as usize].sx =
        player.psprites[PSpriteNum::Weapon as usize].sx;
    player.psprites[PSpriteNum::Flash as usize].sy =
        player.psprites[PSpriteNum::Weapon as usize].sy;
}
