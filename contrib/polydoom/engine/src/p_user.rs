use crate::d_mode::GameMode;
use crate::d_player::CheatFlags;
use crate::d_player::PlayerId;
use crate::d_player::PlayerState;
use crate::d_player::PowerType;
use crate::d_player::{WeaponType, weapontype_from_raw};
use crate::index::ToIndex;
use crate::p_mobj::MobjFlags;
use crate::p_mobj::PMobjState;

pub use crate::consts::p_user::{ANG5, INVERSECOLORMAP, MAXBOB, VIEWHEIGHT};
use crate::d_ticcmd::{
    BT_CHANGE, BT_SPECIAL, BT_USE, BT_WEAPONMASK, BT_WEAPONSHIFT,
};
use crate::game_state::GameState;
use crate::info::StateId;
use crate::m_fixed::FRACUNIT;
use crate::m_fixed::Fixed;
use crate::m_fixed::fixed_mul;
use crate::p_map::use_lines;
use crate::p_mobj::MobjId;
use crate::p_mobj::StateNum;
use crate::p_mobj::set_mobj_state;
use crate::p_pspr::move_psprites;
use crate::p_spec::player_in_special_sector;
use crate::r_main::point_to_angle2;
use crate::tables::ANG90;
use crate::tables::ANG180;
use crate::tables::Angle;
use crate::tables::FINEANGLES;
use crate::tables::FINEMASK;
use crate::tables::fine_cosine;
use crate::tables::fine_sine;
#[derive(Default)]
pub struct PUserState {
    onground: bool,
}

pub fn p_thrust(
    p_mobj: &mut PMobjState,
    mo: MobjId,
    angle: Angle,
    amount: Fixed,
) {
    let angle = angle.fine();
    let mo = p_mobj.mo_mut(mo);
    mo.momx += fixed_mul(amount, fine_cosine(angle));
    mo.momy += fixed_mul(amount, fine_sine(angle));
}
pub fn calc_height(state: &mut GameState, player_id: PlayerId) {
    let player = &mut state.game.g_game.players[player_id];

    let player_mo = player.mobj();
    player.bob = fixed_mul(
        state.world.p_mobj.mo(player_mo).momx,
        state.world.p_mobj.mo(player_mo).momx,
    ) + fixed_mul(
        state.world.p_mobj.mo(player_mo).momy,
        state.world.p_mobj.mo(player_mo).momy,
    );
    player.bob >>= 2;
    if player.bob > Fixed(MAXBOB) {
        player.bob = Fixed(MAXBOB);
    }
    if player.cheats.contains(CheatFlags::NOMOMENTUM)
        || !state.world.p_user.onground
    {
        player.viewz = state.world.p_mobj.mo(player_mo).z + VIEWHEIGHT;
        if player.viewz
            > state.world.p_mobj.mo(player_mo).ceilingz - 4 * FRACUNIT
        {
            player.viewz =
                state.world.p_mobj.mo(player_mo).ceilingz - 4 * FRACUNIT;
        }
        player.viewz = state.world.p_mobj.mo(player_mo).z + player.viewheight;
        return;
    }
    let angle: i32 =
        (FINEANGLES / 20 * state.world.p_tick.leveltime) & FINEMASK;
    let bob: Fixed = fixed_mul(player.bob / 2, fine_sine(angle.idx()));
    if player.playerstate == PlayerState::Live {
        player.viewheight += player.deltaviewheight;
        if player.viewheight > VIEWHEIGHT {
            player.viewheight = VIEWHEIGHT;
            player.deltaviewheight = Fixed::ZERO;
        }
        if player.viewheight < (VIEWHEIGHT / 2) {
            player.viewheight = VIEWHEIGHT / 2;
            if player.deltaviewheight <= Fixed::ZERO {
                player.deltaviewheight = Fixed(1);
            }
        }
        if player.deltaviewheight != Fixed::ZERO {
            player.deltaviewheight += FRACUNIT / 4;
            if player.deltaviewheight == Fixed::ZERO {
                player.deltaviewheight = Fixed(1);
            }
        }
    }
    player.viewz = state.world.p_mobj.mo(player_mo).z + player.viewheight + bob;
    if player.viewz > state.world.p_mobj.mo(player_mo).ceilingz - 4 * FRACUNIT {
        player.viewz = state.world.p_mobj.mo(player_mo).ceilingz - 4 * FRACUNIT;
    }
}
pub fn move_player(state: &mut GameState, player_id: PlayerId) {
    let cmd = state.game.g_game.players[player_id].cmd;
    let player_mo = state.game.g_game.players[player_id].mobj();
    {
        let mo = state.world.p_mobj.mo_mut(player_mo);
        mo.angle += Angle((i32::from(cmd.angleturn) << 16).cast_unsigned());
    }
    let (z, floorz, angle) = {
        let mo = state.world.p_mobj.mo(player_mo);
        (mo.z, mo.floorz, mo.angle)
    };
    state.world.p_user.onground = z <= floorz;
    if i32::from(cmd.forwardmove) != 0 && state.world.p_user.onground {
        p_thrust(
            &mut state.world.p_mobj,
            player_mo,
            angle,
            Fixed(i32::from(cmd.forwardmove) * 2048),
        );
    }
    if i32::from(cmd.sidemove) != 0 && state.world.p_user.onground {
        p_thrust(
            &mut state.world.p_mobj,
            player_mo,
            angle - ANG90,
            Fixed(i32::from(cmd.sidemove) * 2048),
        );
    }
    if (i32::from(cmd.forwardmove) != 0 || i32::from(cmd.sidemove) != 0)
        && state.world.p_mobj.mo(player_mo).state
            == Some(StateId(StateNum::Play as u32))
    {
        set_mobj_state(state, player_mo, StateNum::PlayRun1);
    }
}
pub fn death_think(state: &mut GameState, player_id: PlayerId) {
    let player = player_id;
    move_psprites(state, player_id);
    if state.game.g_game.players[player].viewheight > 6 * FRACUNIT {
        state.game.g_game.players[player].viewheight -= FRACUNIT;
    }
    if state.game.g_game.players[player].viewheight < 6 * FRACUNIT {
        state.game.g_game.players[player].viewheight = 6 * FRACUNIT;
    }
    state.game.g_game.players[player].deltaviewheight = Fixed::ZERO;
    let player_mo = state.game.g_game.players[player].mobj();
    state.world.p_user.onground = state.world.p_mobj.mo(player_mo).z
        <= state.world.p_mobj.mo(player_mo).floorz;
    calc_height(state, player);
    if let Some(attacker) = state.game.g_game.players[player]
        .attacker
        .filter(|&attacker| {
            Some(attacker) != state.game.g_game.players[player].mo
        })
        .filter(|&attacker| state.world.p_mobj.is_live(attacker))
    {
        let angle: Angle = point_to_angle2(
            state.world.p_mobj.mo(player_mo).x,
            state.world.p_mobj.mo(player_mo).y,
            state.world.p_mobj.mo(attacker).x,
            state.world.p_mobj.mo(attacker).y,
        );
        let delta: Angle = angle - state.world.p_mobj.mo(player_mo).angle;
        if delta < ANG5 || delta > -ANG5 {
            state.world.p_mobj.mo_mut(player_mo).angle = angle;
            if state.game.g_game.players[player].damagecount != 0 {
                state.game.g_game.players[player].damagecount -= 1;
            }
        } else if delta < ANG180 {
            state.world.p_mobj.mo_mut(player_mo).angle =
                state.world.p_mobj.mo(player_mo).angle + ANG5;
        } else {
            state.world.p_mobj.mo_mut(player_mo).angle =
                state.world.p_mobj.mo(player_mo).angle - ANG5;
        }
    } else if state.game.g_game.players[player].damagecount != 0 {
        state.game.g_game.players[player].damagecount -= 1;
    }
    if state.game.g_game.players[player].cmd.buttons & BT_USE != 0 {
        state.game.g_game.players[player].playerstate = PlayerState::Reborn;
    }
}
/// A weapon key in the ticcmd asks to change weapons (the chainsaw and super
/// shotgun share keys).
fn change_weapon(state: &mut GameState, player_id: PlayerId) {
    let player = player_id;
    if state.game.g_game.players[player_id].cmd.buttons & BT_CHANGE != 0 {
        let mut newweapon: WeaponType = weapontype_from_raw(i32::from(
            (state.game.g_game.players[player_id].cmd.buttons & BT_WEAPONMASK)
                >> BT_WEAPONSHIFT,
        ));
        if newweapon == WeaponType::Fist
            && state.game.g_game.players[player].weaponowned
                [WeaponType::Chainsaw]
            && !(state.game.g_game.players[player].readyweapon
                == WeaponType::Chainsaw
                && state.game.g_game.players[player].powers
                    [PowerType::Strength]
                    != 0)
        {
            newweapon = WeaponType::Chainsaw;
        }
        if state.game.doomstat.gamemode == GameMode::Commercial
            && newweapon == WeaponType::Shotgun
            && state.game.g_game.players[player].weaponowned
                [WeaponType::Supershotgun]
            && state.game.g_game.players[player].readyweapon
                != WeaponType::Supershotgun
        {
            newweapon = WeaponType::Supershotgun;
        }
        if state.game.g_game.players[player].weaponowned[newweapon]
            && newweapon != state.game.g_game.players[player].readyweapon
            && (newweapon != WeaponType::Plasma && newweapon != WeaponType::Bfg
                || state.game.doomstat.gamemode != GameMode::Shareware)
        {
            state.game.g_game.players[player].pendingweapon = newweapon;
        }
    }
}

/// Runs down the power-up timers and the damage and pickup flashes, and picks
/// the player's screen tint (inverse map for invulnerability, light
/// amplification for the visor).
fn tick_down_powers(
    state: &mut GameState,
    player_id: PlayerId,
    player_mo: MobjId,
) {
    let player = player_id;
    if state.game.g_game.players[player].powers[PowerType::Strength] != 0 {
        state.game.g_game.players[player].powers[PowerType::Strength] += 1;
    }
    if state.game.g_game.players[player].powers[PowerType::Invulnerability] != 0
    {
        state.game.g_game.players[player].powers[PowerType::Invulnerability] -=
            1;
    }
    if state.game.g_game.players[player].powers[PowerType::Invisibility] != 0 {
        state.game.g_game.players[player].powers[PowerType::Invisibility] -= 1;
        if state.game.g_game.players[player].powers[PowerType::Invisibility]
            == 0
        {
            state.world.p_mobj.mo_mut(player_mo).flags &= !MobjFlags::SHADOW;
        }
    }
    if state.game.g_game.players[player].powers[PowerType::Infrared] != 0 {
        state.game.g_game.players[player].powers[PowerType::Infrared] -= 1;
    }
    if state.game.g_game.players[player].powers[PowerType::Ironfeet] != 0 {
        state.game.g_game.players[player].powers[PowerType::Ironfeet] -= 1;
    }
    if state.game.g_game.players[player].damagecount != 0 {
        state.game.g_game.players[player].damagecount -= 1;
    }
    if state.game.g_game.players[player].bonuscount != 0 {
        state.game.g_game.players[player].bonuscount -= 1;
    }
    if state.game.g_game.players[player].powers[PowerType::Invulnerability] != 0
    {
        if state.game.g_game.players[player].powers[PowerType::Invulnerability]
            > 4 * 32
            || state.game.g_game.players[player].powers
                [PowerType::Invulnerability]
                & 8
                != 0
        {
            state.game.g_game.players[player].fixedcolormap = INVERSECOLORMAP;
        } else {
            state.game.g_game.players[player].fixedcolormap = 0;
        }
    } else if state.game.g_game.players[player].powers[PowerType::Infrared] != 0
    {
        if state.game.g_game.players[player].powers[PowerType::Infrared]
            > 4 * 32
            || state.game.g_game.players[player].powers[PowerType::Infrared] & 8
                != 0
        {
            state.game.g_game.players[player].fixedcolormap = 1;
        } else {
            state.game.g_game.players[player].fixedcolormap = 0;
        }
    } else {
        state.game.g_game.players[player].fixedcolormap = 0;
    }
}

pub fn player_think(state: &mut GameState, player_id: PlayerId) {
    let player = player_id;
    let player_mo = state.game.g_game.players[player].mobj();
    if state.game.g_game.players[player]
        .cheats
        .contains(CheatFlags::NOCLIP)
    {
        state.world.p_mobj.mo_mut(player_mo).flags |= MobjFlags::NOCLIP;
    } else {
        state.world.p_mobj.mo_mut(player_mo).flags &= !MobjFlags::NOCLIP;
    }
    if state
        .world
        .p_mobj
        .mo(player_mo)
        .flags
        .contains(MobjFlags::JUSTATTACKED)
    {
        state.game.g_game.players[player_id].cmd.angleturn = 0;
        state.game.g_game.players[player_id].cmd.forwardmove =
            (0xc800 / 512) as i8;
        state.game.g_game.players[player_id].cmd.sidemove = 0;
        state.world.p_mobj.mo_mut(player_mo).flags &= !MobjFlags::JUSTATTACKED;
    }
    if state.game.g_game.players[player].playerstate == PlayerState::Dead {
        death_think(state, player_id);
        return;
    }
    if state.world.p_mobj.mo(player_mo).reactiontime != 0 {
        state.world.p_mobj.mo_mut(player_mo).reactiontime -= 1;
    } else {
        move_player(state, player_id);
    }
    calc_height(state, player_id);
    if state
        .world
        .p_setup
        .sector_mut(
            state.world.p_setup.subsectors
                [state.world.p_mobj.mo(player_mo).subsector.0 as usize]
                .sector,
        )
        .special
        != 0
    {
        player_in_special_sector(state, player_id);
    }
    if state.game.g_game.players[player_id].cmd.buttons & BT_SPECIAL != 0 {
        state.game.g_game.players[player_id].cmd.buttons = 0_u8;
    }
    change_weapon(state, player_id);
    if state.game.g_game.players[player_id].cmd.buttons & BT_USE != 0 {
        if !state.game.g_game.players[player].usedown {
            use_lines(state, player_id);
            state.game.g_game.players[player].usedown = true;
        }
    } else {
        state.game.g_game.players[player].usedown = false;
    }
    move_psprites(state, player_id);
    tick_down_powers(state, player_id, player_mo);
}
