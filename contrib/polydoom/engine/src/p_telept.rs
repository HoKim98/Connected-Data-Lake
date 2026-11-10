use crate::{
    d_mode::GameVersion,
    game_state::GameState,
    index::ToIndex,
    m_fixed::Fixed,
    p_map::teleport_move,
    p_mobj::{MobjFlags, MobjId, MobjType, ThinkerFn, spawn_mobj},
    p_setup::LineId,
    p_tick::ThinkerPayload,
    s_sound::{SoundOrigin, s_start_sound},
    sounds::SfxName,
    tables::{fine_cosine, fine_sine},
};
pub fn teleport(
    state: &mut GameState,
    line: LineId,
    side: i32,
    thing: MobjId,
) -> bool {
    if state
        .world
        .p_mobj
        .mo(thing)
        .flags
        .contains(MobjFlags::MISSILE)
    {
        return false;
    }
    if side == 1 {
        return false;
    }
    let tag = i32::from(state.world.p_setup.line(line).tag);
    for i in 0..state.world.p_setup.numsectors {
        if i32::from(state.world.p_setup.sectors[i.idx()].tag) != tag {
            continue;
        }
        let mut cursor = state.world.p_tick.head();
        while let Some(id) = cursor {
            if let ThinkerPayload::Mobj(m) = state.world.p_tick.payload(id) {
                let (is_live_mobj, m_type, m_subsector, m_x, m_y, m_angle) = {
                    let mo = state.world.p_mobj.mo(m);
                    (
                        matches!(mo.thinker.function, ThinkerFn::Mobj(_)),
                        mo.kind,
                        mo.subsector,
                        mo.x,
                        mo.y,
                        mo.angle,
                    )
                };
                if is_live_mobj
                    && m_type as u32
                        == (MobjType::Teleportman as i32).cast_unsigned()
                {
                    let sector = state.world.p_setup.subsectors
                        [m_subsector.0 as usize]
                        .sector;
                    if sector.0 == i.cast_unsigned() {
                        let (oldx, oldy, oldz) = {
                            let t = state.world.p_mobj.mo(thing);
                            (t.x, t.y, t.z)
                        };
                        if !teleport_move(state, thing, m_x, m_y) {
                            return false;
                        }
                        if state.game.doomstat.gameversion != GameVersion::Final
                        {
                            let t = state.world.p_mobj.mo_mut(thing);
                            t.z = t.floorz;
                        }
                        if let Some(thing_player) =
                            state.world.p_mobj.mo(thing).player
                        {
                            let thing_z = state.world.p_mobj.mo(thing).z;
                            let p = state.game.g_game.player_mut(thing_player);
                            p.viewz = thing_z + p.viewheight;
                        }
                        let fog =
                            spawn_mobj(state, oldx, oldy, oldz, MobjType::Tfog);
                        s_start_sound(
                            state,
                            SoundOrigin::Mobj(fog),
                            SfxName::Telept,
                        );
                        let an = m_angle.fine();
                        let thing_z = state.world.p_mobj.mo(thing).z;
                        let fog = spawn_mobj(
                            state,
                            m_x + 20 * fine_cosine(an),
                            m_y + 20 * fine_sine(an),
                            thing_z,
                            MobjType::Tfog,
                        );
                        s_start_sound(
                            state,
                            SoundOrigin::Mobj(fog),
                            SfxName::Telept,
                        );
                        let t = state.world.p_mobj.mo_mut(thing);
                        if t.player.is_some() {
                            t.reactiontime = 18;
                        }
                        t.angle = m_angle;
                        t.momz = Fixed::ZERO;
                        t.momy = t.momz;
                        t.momx = t.momy;
                        return true;
                    }
                }
            }
            cursor = state.world.p_tick.next(id);
        }
    }
    false
}
