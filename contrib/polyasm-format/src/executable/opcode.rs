//! Closed, named opcode registry of the PolyASM executable ISA.

/// Operand schema attached to one named PolyASM instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum OperandLayout {
    None,
    Target,
    RegistersTarget(u8),
    Register,
    RegisterTarget,
    TwoRegistersTarget,
    RegisterImmediate8Target,
    RegisterImmediate32Target,
    JumpTable,
    TwoRegisters,
    RegisterI8,
    RegisterI16,
    RegisterI32,
    RegisterI64,
    PackedRegisters,
    PackedU6,
    TwoRegistersU8,
    TwoRegistersI8,
    TwoRegistersU32,
    FourRegisters,
    AddressOffset,
    AddressGuarded,
    U32,
    Byte,
    RegisterU32,
    U32Register,
    ThreeRegisters,
    SixRegisters,
    Atomic,
    Unsupported,
}

macro_rules! define_opcodes {
    ($($name:ident = $tag:literal => $layout:ident $(($value:literal))?;)+) => {
        /// A named instruction in the public PolyASM executable ISA.
        #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u16)]
        pub enum Opcode { $($name = $tag,)+ }

        impl Opcode {
            /// Decodes one independent PolyASM wire tag.
            pub const fn from_tag(tag: u16) -> Option<Self> {
                match tag { $($tag => Some(Self::$name),)+ _ => None }
            }

            /// Returns this instruction's independent PolyASM wire tag.
            #[inline]
            pub const fn tag(self) -> u16 { self as u16 }

            /// Returns the named operand schema owned by this opcode.
            #[doc(hidden)]
            pub const fn operand_layout(self) -> OperandLayout {
                match self {
                    $(Self::$name => OperandLayout::$layout $(($value))?,)+
                }
            }
        }
    };
}

macro_rules! opcode_registry {
    ($macro:ident) => {
        $macro! {
                Nop = 4096 => None;
                Ret = 4097 => None;
                Call = 4098 => Target;
                Call1 = 4099 => RegistersTarget(1);
                Call2 = 4100 => RegistersTarget(2);
                Call3 = 4101 => RegistersTarget(3);
                Call4 = 4102 => RegistersTarget(4);
                CallIndirect = 4103 => Register;
                Jump = 4104 => Target;
                XJump = 4105 => Register;
                BrIf = 4106 => RegisterTarget;
                BrIfNot = 4107 => RegisterTarget;
                BrIfXeq32 = 4108 => TwoRegistersTarget;
                BrIfXneq32 = 4109 => TwoRegistersTarget;
                BrIfXslt32 = 4110 => TwoRegistersTarget;
                BrIfXslteq32 = 4111 => TwoRegistersTarget;
                BrIfXult32 = 4112 => TwoRegistersTarget;
                BrIfXulteq32 = 4113 => TwoRegistersTarget;
                BrIfXeq64 = 4114 => TwoRegistersTarget;
                BrIfXneq64 = 4115 => TwoRegistersTarget;
                BrIfXslt64 = 4116 => TwoRegistersTarget;
                BrIfXslteq64 = 4117 => TwoRegistersTarget;
                BrIfXult64 = 4118 => TwoRegistersTarget;
                BrIfXulteq64 = 4119 => TwoRegistersTarget;
                BrIfXeq32I8 = 4120 => RegisterImmediate8Target;
                BrIfXeq32I32 = 4121 => RegisterImmediate32Target;
                BrIfXneq32I8 = 4122 => RegisterImmediate8Target;
                BrIfXneq32I32 = 4123 => RegisterImmediate32Target;
                BrIfXslt32I8 = 4124 => RegisterImmediate8Target;
                BrIfXslt32I32 = 4125 => RegisterImmediate32Target;
                BrIfXsgt32I8 = 4126 => RegisterImmediate8Target;
                BrIfXsgt32I32 = 4127 => RegisterImmediate32Target;
                BrIfXslteq32I8 = 4128 => RegisterImmediate8Target;
                BrIfXslteq32I32 = 4129 => RegisterImmediate32Target;
                BrIfXsgteq32I8 = 4130 => RegisterImmediate8Target;
                BrIfXsgteq32I32 = 4131 => RegisterImmediate32Target;
                BrIfXult32U8 = 4132 => RegisterImmediate8Target;
                BrIfXult32U32 = 4133 => RegisterImmediate32Target;
                BrIfXulteq32U8 = 4134 => RegisterImmediate8Target;
                BrIfXulteq32U32 = 4135 => RegisterImmediate32Target;
                BrIfXugt32U8 = 4136 => RegisterImmediate8Target;
                BrIfXugt32U32 = 4137 => RegisterImmediate32Target;
                BrIfXugteq32U8 = 4138 => RegisterImmediate8Target;
                BrIfXugteq32U32 = 4139 => RegisterImmediate32Target;
                BrIfXeq64I8 = 4140 => RegisterImmediate8Target;
                BrIfXeq64I32 = 4141 => RegisterImmediate32Target;
                BrIfXneq64I8 = 4142 => RegisterImmediate8Target;
                BrIfXneq64I32 = 4143 => RegisterImmediate32Target;
                BrIfXslt64I8 = 4144 => RegisterImmediate8Target;
                BrIfXslt64I32 = 4145 => RegisterImmediate32Target;
                BrIfXsgt64I8 = 4146 => RegisterImmediate8Target;
                BrIfXsgt64I32 = 4147 => RegisterImmediate32Target;
                BrIfXslteq64I8 = 4148 => RegisterImmediate8Target;
                BrIfXslteq64I32 = 4149 => RegisterImmediate32Target;
                BrIfXsgteq64I8 = 4150 => RegisterImmediate8Target;
                BrIfXsgteq64I32 = 4151 => RegisterImmediate32Target;
                BrIfXult64U8 = 4152 => RegisterImmediate8Target;
                BrIfXult64U32 = 4153 => RegisterImmediate32Target;
                BrIfXulteq64U8 = 4154 => RegisterImmediate8Target;
                BrIfXulteq64U32 = 4155 => RegisterImmediate32Target;
                BrIfXugt64U8 = 4156 => RegisterImmediate8Target;
                BrIfXugt64U32 = 4157 => RegisterImmediate32Target;
                BrIfXugteq64U8 = 4158 => RegisterImmediate8Target;
                BrIfXugteq64U32 = 4159 => RegisterImmediate32Target;
                BrTable32 = 4160 => JumpTable;
                Xmov = 4161 => TwoRegisters;
                Xzero = 4162 => Register;
                Xone = 4163 => Register;
                Xconst8 = 4164 => RegisterI8;
                Xconst16 = 4165 => RegisterI16;
                Xconst32 = 4166 => RegisterI32;
                Xconst64 = 4167 => RegisterI64;
                Xadd32 = 4168 => PackedRegisters;
                Xadd32U8 = 4169 => TwoRegistersU8;
                Xadd32U32 = 4170 => TwoRegistersU32;
                Xadd64 = 4171 => PackedRegisters;
                Xadd64U8 = 4172 => TwoRegistersU8;
                Xadd64U32 = 4173 => TwoRegistersU32;
                Xmadd32 = 4174 => FourRegisters;
                Xmadd64 = 4175 => FourRegisters;
                Xsub32 = 4176 => PackedRegisters;
                Xsub32U8 = 4177 => TwoRegistersU8;
                Xsub32U32 = 4178 => TwoRegistersU32;
                Xsub64 = 4179 => PackedRegisters;
                Xsub64U8 = 4180 => TwoRegistersU8;
                Xsub64U32 = 4181 => TwoRegistersU32;
                XMul32 = 4182 => PackedRegisters;
                Xmul32S8 = 4183 => TwoRegistersI8;
                Xmul32S32 = 4184 => TwoRegistersU32;
                XMul64 = 4185 => PackedRegisters;
                Xmul64S8 = 4186 => TwoRegistersI8;
                Xmul64S32 = 4187 => TwoRegistersU32;
                Xctz32 = 4188 => TwoRegisters;
                Xctz64 = 4189 => TwoRegisters;
                Xclz32 = 4190 => TwoRegisters;
                Xclz64 = 4191 => TwoRegisters;
                Xpopcnt32 = 4192 => TwoRegisters;
                Xpopcnt64 = 4193 => TwoRegisters;
                Xrotl32 = 4194 => PackedRegisters;
                Xrotl64 = 4195 => PackedRegisters;
                Xrotr32 = 4196 => PackedRegisters;
                Xrotr64 = 4197 => PackedRegisters;
                Xshl32 = 4198 => PackedRegisters;
                Xshr32S = 4199 => PackedRegisters;
                Xshr32U = 4200 => PackedRegisters;
                Xshl64 = 4201 => PackedRegisters;
                Xshr64S = 4202 => PackedRegisters;
                Xshr64U = 4203 => PackedRegisters;
                Xshl32U6 = 4204 => PackedU6;
                Xshr32SU6 = 4205 => PackedU6;
                Xshr32UU6 = 4206 => PackedU6;
                Xshl64U6 = 4207 => PackedU6;
                Xshr64SU6 = 4208 => PackedU6;
                Xshr64UU6 = 4209 => PackedU6;
                Xneg32 = 4210 => TwoRegisters;
                Xneg64 = 4211 => TwoRegisters;
                Xeq64 = 4212 => PackedRegisters;
                Xneq64 = 4213 => PackedRegisters;
                Xslt64 = 4214 => PackedRegisters;
                Xslteq64 = 4215 => PackedRegisters;
                Xult64 = 4216 => PackedRegisters;
                Xulteq64 = 4217 => PackedRegisters;
                Xeq32 = 4218 => PackedRegisters;
                Xneq32 = 4219 => PackedRegisters;
                Xslt32 = 4220 => PackedRegisters;
                Xslteq32 = 4221 => PackedRegisters;
                Xult32 = 4222 => PackedRegisters;
                Xulteq32 = 4223 => PackedRegisters;
                XLoad8U32O32 = 4224 => AddressOffset;
                XLoad8S32O32 = 4225 => AddressOffset;
                XLoad16LeU32O32 = 4226 => AddressOffset;
                XLoad16LeS32O32 = 4227 => AddressOffset;
                XLoad32LeO32 = 4228 => AddressOffset;
                XLoad64LeO32 = 4229 => AddressOffset;
                XStore8O32 = 4230 => AddressOffset;
                XStore16LeO32 = 4231 => AddressOffset;
                XStore32LeO32 = 4232 => AddressOffset;
                XStore64LeO32 = 4233 => AddressOffset;
                XLoad8U32Z = 4234 => AddressOffset;
                XLoad8S32Z = 4235 => AddressOffset;
                XLoad16LeU32Z = 4236 => AddressOffset;
                XLoad16LeS32Z = 4237 => AddressOffset;
                XLoad32LeZ = 4238 => AddressOffset;
                XLoad64LeZ = 4239 => AddressOffset;
                XStore8Z = 4240 => AddressOffset;
                XStore16LeZ = 4241 => AddressOffset;
                XStore32LeZ = 4242 => AddressOffset;
                XStore64LeZ = 4243 => AddressOffset;
                XLoad8U32G32 = 4244 => AddressGuarded;
                XLoad8S32G32 = 4245 => AddressGuarded;
                XLoad16LeU32G32 = 4246 => AddressGuarded;
                XLoad16LeS32G32 = 4247 => AddressGuarded;
                XLoad32LeG32 = 4248 => AddressGuarded;
                XLoad64LeG32 = 4249 => AddressGuarded;
                XStore8G32 = 4250 => AddressGuarded;
                XStore16LeG32 = 4251 => AddressGuarded;
                XStore32LeG32 = 4252 => AddressGuarded;
                XStore64LeG32 = 4253 => AddressGuarded;
                XLoad8U32G32Bne = 4254 => AddressGuarded;
                XLoad8S32G32Bne = 4255 => AddressGuarded;
                XLoad16LeU32G32Bne = 4256 => AddressGuarded;
                XLoad16LeS32G32Bne = 4257 => AddressGuarded;
                XLoad32LeG32Bne = 4258 => AddressGuarded;
                XLoad64LeG32Bne = 4259 => AddressGuarded;
                XStore8G32Bne = 4260 => AddressGuarded;
                XStore16LeG32Bne = 4261 => AddressGuarded;
                XStore32LeG32Bne = 4262 => AddressGuarded;
                XStore64LeG32Bne = 4263 => AddressGuarded;
                PushFrame = 4264 => None;
                PopFrame = 4265 => None;
                PushFrameSave = 4266 => U32;
                PopFrameRestore = 4267 => U32;
                StackAlloc32 = 4268 => U32;
                StackFree32 = 4269 => U32;
                Zext8 = 4270 => TwoRegisters;
                Zext16 = 4271 => TwoRegisters;
                Zext32 = 4272 => TwoRegisters;
                Sext8 = 4273 => TwoRegisters;
                Sext16 = 4274 => TwoRegisters;
                Sext32 = 4275 => TwoRegisters;
                XAbs32 = 4276 => TwoRegisters;
                XAbs64 = 4277 => TwoRegisters;
                XDiv32S = 4278 => PackedRegisters;
                XDiv64S = 4279 => PackedRegisters;
                XDiv32U = 4280 => PackedRegisters;
                XDiv64U = 4281 => PackedRegisters;
                XRem32S = 4282 => PackedRegisters;
                XRem64S = 4283 => PackedRegisters;
                XRem32U = 4284 => PackedRegisters;
                XRem64U = 4285 => PackedRegisters;
                XBand32 = 4286 => PackedRegisters;
                Xband32S8 = 4287 => TwoRegistersI8;
                Xband32S32 = 4288 => TwoRegistersU32;
                XBand64 = 4289 => PackedRegisters;
                Xband64S8 = 4290 => TwoRegistersI8;
                Xband64S32 = 4291 => TwoRegistersU32;
                XBor32 = 4292 => PackedRegisters;
                Xbor32S8 = 4293 => TwoRegistersI8;
                Xbor32S32 = 4294 => TwoRegistersU32;
                XBor64 = 4295 => PackedRegisters;
                Xbor64S8 = 4296 => TwoRegistersI8;
                Xbor64S32 = 4297 => TwoRegistersU32;
                XBxor32 = 4298 => PackedRegisters;
                Xbxor32S8 = 4299 => TwoRegistersI8;
                Xbxor32S32 = 4300 => TwoRegistersU32;
                XBxor64 = 4301 => PackedRegisters;
                Xbxor64S8 = 4302 => TwoRegistersI8;
                Xbxor64S32 = 4303 => TwoRegistersU32;
                XBnot32 = 4304 => TwoRegisters;
                XBnot64 = 4305 => TwoRegisters;
                Xmin32U = 4306 => PackedRegisters;
                Xmin32S = 4307 => PackedRegisters;
                Xmax32U = 4308 => PackedRegisters;
                Xmax32S = 4309 => PackedRegisters;
                Xmin64U = 4310 => PackedRegisters;
                Xmin64S = 4311 => PackedRegisters;
                Xmax64U = 4312 => PackedRegisters;
                Xmax64S = 4313 => PackedRegisters;
                XSelect32 = 4314 => FourRegisters;
                XSelect64 = 4315 => FourRegisters;
                Trap = 4316 => None;
                CallIndirectHost = 4317 => Byte;
                Xpcadd = 4318 => RegisterTarget;
                XmovFp = 4319 => Register;
                XmovLr = 4320 => Register;
                Bswap32 = 4321 => TwoRegisters;
                Bswap64 = 4322 => TwoRegisters;
                Xadd32UoverflowTrap = 4323 => PackedRegisters;
                Xadd64UoverflowTrap = 4324 => PackedRegisters;
                XMulHi64S = 4325 => PackedRegisters;
                XMulHi64U = 4326 => PackedRegisters;
                Xbmask32 = 4327 => TwoRegisters;
                Xbmask64 = 4328 => TwoRegisters;
                XLoad16BeU32O32 = 4329 => AddressOffset;
                XLoad16BeS32O32 = 4330 => AddressOffset;
                XLoad32BeO32 = 4331 => AddressOffset;
                XLoad64BeO32 = 4332 => AddressOffset;
                XStore16BeO32 = 4333 => AddressOffset;
                XStore32BeO32 = 4334 => AddressOffset;
                XStore64BeO32 = 4335 => AddressOffset;
                Fload32BeO32 = 4336 => AddressOffset;
                Fload64BeO32 = 4337 => AddressOffset;
                Fstore32BeO32 = 4338 => AddressOffset;
                Fstore64BeO32 = 4339 => AddressOffset;
                Fload32LeO32 = 4340 => AddressOffset;
                Fload64LeO32 = 4341 => AddressOffset;
                Fstore32LeO32 = 4342 => AddressOffset;
                Fstore64LeO32 = 4343 => AddressOffset;
                Fload32LeZ = 4344 => AddressOffset;
                Fload64LeZ = 4345 => AddressOffset;
                Fstore32LeZ = 4346 => AddressOffset;
                Fstore64LeZ = 4347 => AddressOffset;
                Fload32LeG32 = 4348 => RegisterU32;
                Fload64LeG32 = 4349 => RegisterU32;
                Fstore32LeG32 = 4350 => U32Register;
                Fstore64LeG32 = 4351 => U32Register;
                VLoad128O32 = 4352 => Unsupported;
                Vstore128LeO32 = 4353 => Unsupported;
                VLoad128Z = 4354 => Unsupported;
                Vstore128LeZ = 4355 => Unsupported;
                VLoad128G32 = 4356 => Unsupported;
                Vstore128LeG32 = 4357 => Unsupported;
                Fmov = 4358 => TwoRegisters;
                Vmov = 4359 => Unsupported;
                BitcastIntFromFloat32 = 4360 => TwoRegisters;
                BitcastIntFromFloat64 = 4361 => TwoRegisters;
                BitcastFloatFromInt32 = 4362 => TwoRegisters;
                BitcastFloatFromInt64 = 4363 => TwoRegisters;
                FConst32 = 4364 => RegisterU32;
                FConst64 = 4365 => RegisterI64;
                Feq32 = 4366 => ThreeRegisters;
                Fneq32 = 4367 => ThreeRegisters;
                Flt32 = 4368 => ThreeRegisters;
                Flteq32 = 4369 => ThreeRegisters;
                Feq64 = 4370 => ThreeRegisters;
                Fneq64 = 4371 => ThreeRegisters;
                Flt64 = 4372 => ThreeRegisters;
                Flteq64 = 4373 => ThreeRegisters;
                FSelect32 = 4374 => FourRegisters;
                FSelect64 = 4375 => FourRegisters;
                F32FromF64 = 4376 => TwoRegisters;
                F64FromF32 = 4377 => TwoRegisters;
                F32FromX32S = 4378 => TwoRegisters;
                F32FromX32U = 4379 => TwoRegisters;
                F32FromX64S = 4380 => TwoRegisters;
                F32FromX64U = 4381 => TwoRegisters;
                F64FromX32S = 4382 => TwoRegisters;
                F64FromX32U = 4383 => TwoRegisters;
                F64FromX64S = 4384 => TwoRegisters;
                F64FromX64U = 4385 => TwoRegisters;
                X32FromF32S = 4386 => TwoRegisters;
                X32FromF32U = 4387 => TwoRegisters;
                X32FromF64S = 4388 => TwoRegisters;
                X32FromF64U = 4389 => TwoRegisters;
                X64FromF32S = 4390 => TwoRegisters;
                X64FromF32U = 4391 => TwoRegisters;
                X64FromF64S = 4392 => TwoRegisters;
                X64FromF64U = 4393 => TwoRegisters;
                X32FromF32SSat = 4394 => TwoRegisters;
                X32FromF32USat = 4395 => TwoRegisters;
                X32FromF64SSat = 4396 => TwoRegisters;
                X32FromF64USat = 4397 => TwoRegisters;
                X64FromF32SSat = 4398 => TwoRegisters;
                X64FromF32USat = 4399 => TwoRegisters;
                X64FromF64SSat = 4400 => TwoRegisters;
                X64FromF64USat = 4401 => TwoRegisters;
                FCopySign32 = 4402 => PackedRegisters;
                FCopySign64 = 4403 => PackedRegisters;
                Fadd32 = 4404 => PackedRegisters;
                Fsub32 = 4405 => PackedRegisters;
                Vsubf32x4 = 4406 => Unsupported;
                Fmul32 = 4407 => PackedRegisters;
                Vmulf32x4 = 4408 => Unsupported;
                Fdiv32 = 4409 => PackedRegisters;
                Vdivf32x4 = 4410 => Unsupported;
                Fmaximum32 = 4411 => PackedRegisters;
                Fminimum32 = 4412 => PackedRegisters;
                Ftrunc32 = 4413 => TwoRegisters;
                Vtrunc32x4 = 4414 => Unsupported;
                Vtrunc64x2 = 4415 => Unsupported;
                Ffloor32 = 4416 => TwoRegisters;
                Vfloor32x4 = 4417 => Unsupported;
                Vfloor64x2 = 4418 => Unsupported;
                Fceil32 = 4419 => TwoRegisters;
                Vceil32x4 = 4420 => Unsupported;
                Vceil64x2 = 4421 => Unsupported;
                Fnearest32 = 4422 => TwoRegisters;
                Fsqrt32 = 4423 => TwoRegisters;
                Vsqrt32x4 = 4424 => Unsupported;
                Vsqrt64x2 = 4425 => Unsupported;
                Fneg32 = 4426 => TwoRegisters;
                Vnegf32x4 = 4427 => Unsupported;
                Fabs32 = 4428 => TwoRegisters;
                Fadd64 = 4429 => PackedRegisters;
                Fsub64 = 4430 => PackedRegisters;
                Fmul64 = 4431 => PackedRegisters;
                Fdiv64 = 4432 => PackedRegisters;
                VDivF64x2 = 4433 => Unsupported;
                Fmaximum64 = 4434 => PackedRegisters;
                Fminimum64 = 4435 => PackedRegisters;
                Ftrunc64 = 4436 => TwoRegisters;
                Ffloor64 = 4437 => TwoRegisters;
                Fceil64 = 4438 => TwoRegisters;
                Fnearest64 = 4439 => TwoRegisters;
                Vnearest32x4 = 4440 => Unsupported;
                Vnearest64x2 = 4441 => Unsupported;
                Fsqrt64 = 4442 => TwoRegisters;
                Fneg64 = 4443 => TwoRegisters;
                Fabs64 = 4444 => TwoRegisters;
                Vconst128 = 4445 => Unsupported;
                VAddI8x16 = 4446 => Unsupported;
                VAddI16x8 = 4447 => Unsupported;
                VAddI32x4 = 4448 => Unsupported;
                VAddI64x2 = 4449 => Unsupported;
                VAddF32x4 = 4450 => Unsupported;
                VAddF64x2 = 4451 => Unsupported;
                VAddI8x16Sat = 4452 => Unsupported;
                VAddU8x16Sat = 4453 => Unsupported;
                VAddI16x8Sat = 4454 => Unsupported;
                VAddU16x8Sat = 4455 => Unsupported;
                VAddpairwiseI16x8S = 4456 => Unsupported;
                VAddpairwiseI32x4S = 4457 => Unsupported;
                VShlI8x16 = 4458 => Unsupported;
                VShlI16x8 = 4459 => Unsupported;
                VShlI32x4 = 4460 => Unsupported;
                VShlI64x2 = 4461 => Unsupported;
                VShrI8x16S = 4462 => Unsupported;
                VShrI16x8S = 4463 => Unsupported;
                VShrI32x4S = 4464 => Unsupported;
                VShrI64x2S = 4465 => Unsupported;
                VShrI8x16U = 4466 => Unsupported;
                VShrI16x8U = 4467 => Unsupported;
                VShrI32x4U = 4468 => Unsupported;
                VShrI64x2U = 4469 => Unsupported;
                VSplatX8 = 4470 => Unsupported;
                VSplatX16 = 4471 => Unsupported;
                VSplatX32 = 4472 => Unsupported;
                VSplatX64 = 4473 => Unsupported;
                VSplatF32 = 4474 => Unsupported;
                VSplatF64 = 4475 => Unsupported;
                VLoad8x8SZ = 4476 => Unsupported;
                VLoad8x8UZ = 4477 => Unsupported;
                VLoad16x4LeSZ = 4478 => Unsupported;
                VLoad16x4LeUZ = 4479 => Unsupported;
                VLoad32x2LeSZ = 4480 => Unsupported;
                VLoad32x2LeUZ = 4481 => Unsupported;
                VBand128 = 4482 => Unsupported;
                VBor128 = 4483 => Unsupported;
                VBxor128 = 4484 => Unsupported;
                VBnot128 = 4485 => Unsupported;
                VBitselect128 = 4486 => Unsupported;
                Vbitmask8x16 = 4487 => Unsupported;
                Vbitmask16x8 = 4488 => Unsupported;
                Vbitmask32x4 = 4489 => Unsupported;
                Vbitmask64x2 = 4490 => Unsupported;
                Valltrue8x16 = 4491 => Unsupported;
                Valltrue16x8 = 4492 => Unsupported;
                Valltrue32x4 = 4493 => Unsupported;
                Valltrue64x2 = 4494 => Unsupported;
                Vanytrue8x16 = 4495 => Unsupported;
                Vanytrue16x8 = 4496 => Unsupported;
                Vanytrue32x4 = 4497 => Unsupported;
                Vanytrue64x2 = 4498 => Unsupported;
                VF32x4FromI32x4S = 4499 => Unsupported;
                VF32x4FromI32x4U = 4500 => Unsupported;
                VF64x2FromI64x2S = 4501 => Unsupported;
                VF64x2FromI64x2U = 4502 => Unsupported;
                VI32x4FromF32x4S = 4503 => Unsupported;
                VI32x4FromF32x4U = 4504 => Unsupported;
                VI64x2FromF64x2S = 4505 => Unsupported;
                VI64x2FromF64x2U = 4506 => Unsupported;
                VWidenLow8x16S = 4507 => Unsupported;
                VWidenLow8x16U = 4508 => Unsupported;
                VWidenLow16x8S = 4509 => Unsupported;
                VWidenLow16x8U = 4510 => Unsupported;
                VWidenLow32x4S = 4511 => Unsupported;
                VWidenLow32x4U = 4512 => Unsupported;
                VWidenHigh8x16S = 4513 => Unsupported;
                VWidenHigh8x16U = 4514 => Unsupported;
                VWidenHigh16x8S = 4515 => Unsupported;
                VWidenHigh16x8U = 4516 => Unsupported;
                VWidenHigh32x4S = 4517 => Unsupported;
                VWidenHigh32x4U = 4518 => Unsupported;
                Vnarrow16x8S = 4519 => Unsupported;
                Vnarrow16x8U = 4520 => Unsupported;
                Vnarrow32x4S = 4521 => Unsupported;
                Vnarrow32x4U = 4522 => Unsupported;
                Vnarrow64x2S = 4523 => Unsupported;
                Vnarrow64x2U = 4524 => Unsupported;
                Vunarrow64x2U = 4525 => Unsupported;
                VFpromoteLow = 4526 => Unsupported;
                VFdemote = 4527 => Unsupported;
                VSubI8x16 = 4528 => Unsupported;
                VSubI16x8 = 4529 => Unsupported;
                VSubI32x4 = 4530 => Unsupported;
                VSubI64x2 = 4531 => Unsupported;
                VSubF64x2 = 4532 => Unsupported;
                VSubI8x16Sat = 4533 => Unsupported;
                VSubU8x16Sat = 4534 => Unsupported;
                VSubI16x8Sat = 4535 => Unsupported;
                VSubU16x8Sat = 4536 => Unsupported;
                VMulI8x16 = 4537 => Unsupported;
                VMulI16x8 = 4538 => Unsupported;
                VMulI32x4 = 4539 => Unsupported;
                VMulI64x2 = 4540 => Unsupported;
                VMulF64x2 = 4541 => Unsupported;
                VQmulrsI16x8 = 4542 => Unsupported;
                VPopcnt8x16 = 4543 => Unsupported;
                XExtractV8x16 = 4544 => Unsupported;
                XExtractV16x8 = 4545 => Unsupported;
                XExtractV32x4 = 4546 => Unsupported;
                XExtractV64x2 = 4547 => Unsupported;
                FExtractV32x4 = 4548 => Unsupported;
                FExtractV64x2 = 4549 => Unsupported;
                VInsertX8 = 4550 => Unsupported;
                VInsertX16 = 4551 => Unsupported;
                VInsertX32 = 4552 => Unsupported;
                VInsertX64 = 4553 => Unsupported;
                VInsertF32 = 4554 => Unsupported;
                VInsertF64 = 4555 => Unsupported;
                Veq8x16 = 4556 => Unsupported;
                Vneq8x16 = 4557 => Unsupported;
                Vslt8x16 = 4558 => Unsupported;
                Vslteq8x16 = 4559 => Unsupported;
                Vult8x16 = 4560 => Unsupported;
                Vulteq8x16 = 4561 => Unsupported;
                Veq16x8 = 4562 => Unsupported;
                Vneq16x8 = 4563 => Unsupported;
                Vslt16x8 = 4564 => Unsupported;
                Vslteq16x8 = 4565 => Unsupported;
                Vult16x8 = 4566 => Unsupported;
                Vulteq16x8 = 4567 => Unsupported;
                Veq32x4 = 4568 => Unsupported;
                Vneq32x4 = 4569 => Unsupported;
                Vslt32x4 = 4570 => Unsupported;
                Vslteq32x4 = 4571 => Unsupported;
                Vult32x4 = 4572 => Unsupported;
                Vulteq32x4 = 4573 => Unsupported;
                Veq64x2 = 4574 => Unsupported;
                Vneq64x2 = 4575 => Unsupported;
                Vslt64x2 = 4576 => Unsupported;
                Vslteq64x2 = 4577 => Unsupported;
                Vult64x2 = 4578 => Unsupported;
                Vulteq64x2 = 4579 => Unsupported;
                Vneg8x16 = 4580 => Unsupported;
                Vneg16x8 = 4581 => Unsupported;
                Vneg32x4 = 4582 => Unsupported;
                Vneg64x2 = 4583 => Unsupported;
                VnegF64x2 = 4584 => Unsupported;
                Vmin8x16S = 4585 => Unsupported;
                Vmin8x16U = 4586 => Unsupported;
                Vmin16x8S = 4587 => Unsupported;
                Vmin16x8U = 4588 => Unsupported;
                Vmax8x16S = 4589 => Unsupported;
                Vmax8x16U = 4590 => Unsupported;
                Vmax16x8S = 4591 => Unsupported;
                Vmax16x8U = 4592 => Unsupported;
                Vmin32x4S = 4593 => Unsupported;
                Vmin32x4U = 4594 => Unsupported;
                Vmax32x4S = 4595 => Unsupported;
                Vmax32x4U = 4596 => Unsupported;
                Vabs8x16 = 4597 => Unsupported;
                Vabs16x8 = 4598 => Unsupported;
                Vabs32x4 = 4599 => Unsupported;
                Vabs64x2 = 4600 => Unsupported;
                Vabsf32x4 = 4601 => Unsupported;
                Vabsf64x2 = 4602 => Unsupported;
                Vmaximumf32x4 = 4603 => Unsupported;
                Vmaximumf64x2 = 4604 => Unsupported;
                Vminimumf32x4 = 4605 => Unsupported;
                Vminimumf64x2 = 4606 => Unsupported;
                VShuffle = 4607 => Unsupported;
                Vswizzlei8x16 = 4608 => Unsupported;
                Vavground8x16 = 4609 => Unsupported;
                Vavground16x8 = 4610 => Unsupported;
                VeqF32x4 = 4611 => Unsupported;
                VneqF32x4 = 4612 => Unsupported;
                VltF32x4 = 4613 => Unsupported;
                VlteqF32x4 = 4614 => Unsupported;
                VeqF64x2 = 4615 => Unsupported;
                VneqF64x2 = 4616 => Unsupported;
                VltF64x2 = 4617 => Unsupported;
                VlteqF64x2 = 4618 => Unsupported;
                Vfma32x4 = 4619 => Unsupported;
                Vfma64x2 = 4620 => Unsupported;
                Vselect = 4621 => Unsupported;
                Xadd128 = 4622 => SixRegisters;
                Xsub128 = 4623 => SixRegisters;
                Xwidemul64S = 4624 => FourRegisters;
                Xwidemul64U = 4625 => FourRegisters;
                AtomicLoadI8 = 4626 => Atomic;
                AtomicLoadI16Little = 4627 => Atomic;
                AtomicLoadI16Big = 4628 => Atomic;
                AtomicLoadI32Little = 4629 => Atomic;
                AtomicLoadI32Big = 4630 => Atomic;
                AtomicLoadI64Little = 4631 => Atomic;
                AtomicLoadI64Big = 4632 => Atomic;
                AtomicStoreI8 = 4633 => Atomic;
                AtomicStoreI16Little = 4634 => Atomic;
                AtomicStoreI16Big = 4635 => Atomic;
                AtomicStoreI32Little = 4636 => Atomic;
                AtomicStoreI32Big = 4637 => Atomic;
                AtomicStoreI64Little = 4638 => Atomic;
                AtomicStoreI64Big = 4639 => Atomic;
                AtomicCompareAndSwapI8 = 4640 => Atomic;
                AtomicCompareAndSwapI16Little = 4641 => Atomic;
                AtomicCompareAndSwapI16Big = 4642 => Atomic;
                AtomicCompareAndSwapI32Little = 4643 => Atomic;
                AtomicCompareAndSwapI32Big = 4644 => Atomic;
                AtomicCompareAndSwapI64Little = 4645 => Atomic;
                AtomicCompareAndSwapI64Big = 4646 => Atomic;
                AtomicAddI8 = 4647 => Atomic;
                AtomicAddI16Little = 4648 => Atomic;
                AtomicAddI16Big = 4649 => Atomic;
                AtomicAddI32Little = 4650 => Atomic;
                AtomicAddI32Big = 4651 => Atomic;
                AtomicAddI64Little = 4652 => Atomic;
                AtomicAddI64Big = 4653 => Atomic;
                AtomicSubI8 = 4654 => Atomic;
                AtomicSubI16Little = 4655 => Atomic;
                AtomicSubI16Big = 4656 => Atomic;
                AtomicSubI32Little = 4657 => Atomic;
                AtomicSubI32Big = 4658 => Atomic;
                AtomicSubI64Little = 4659 => Atomic;
                AtomicSubI64Big = 4660 => Atomic;
                AtomicAndI8 = 4661 => Atomic;
                AtomicAndI16Little = 4662 => Atomic;
                AtomicAndI16Big = 4663 => Atomic;
                AtomicAndI32Little = 4664 => Atomic;
                AtomicAndI32Big = 4665 => Atomic;
                AtomicAndI64Little = 4666 => Atomic;
                AtomicAndI64Big = 4667 => Atomic;
                AtomicNandI8 = 4668 => Atomic;
                AtomicNandI16Little = 4669 => Atomic;
                AtomicNandI16Big = 4670 => Atomic;
                AtomicNandI32Little = 4671 => Atomic;
                AtomicNandI32Big = 4672 => Atomic;
                AtomicNandI64Little = 4673 => Atomic;
                AtomicNandI64Big = 4674 => Atomic;
                AtomicOrI8 = 4675 => Atomic;
                AtomicOrI16Little = 4676 => Atomic;
                AtomicOrI16Big = 4677 => Atomic;
                AtomicOrI32Little = 4678 => Atomic;
                AtomicOrI32Big = 4679 => Atomic;
                AtomicOrI64Little = 4680 => Atomic;
                AtomicOrI64Big = 4681 => Atomic;
                AtomicXorI8 = 4682 => Atomic;
                AtomicXorI16Little = 4683 => Atomic;
                AtomicXorI16Big = 4684 => Atomic;
                AtomicXorI32Little = 4685 => Atomic;
                AtomicXorI32Big = 4686 => Atomic;
                AtomicXorI64Little = 4687 => Atomic;
                AtomicXorI64Big = 4688 => Atomic;
                AtomicExchangeI8 = 4689 => Atomic;
                AtomicExchangeI16Little = 4690 => Atomic;
                AtomicExchangeI16Big = 4691 => Atomic;
                AtomicExchangeI32Little = 4692 => Atomic;
                AtomicExchangeI32Big = 4693 => Atomic;
                AtomicExchangeI64Little = 4694 => Atomic;
                AtomicExchangeI64Big = 4695 => Atomic;
                AtomicSignedMinI8 = 4696 => Atomic;
                AtomicSignedMinI16Little = 4697 => Atomic;
                AtomicSignedMinI16Big = 4698 => Atomic;
                AtomicSignedMinI32Little = 4699 => Atomic;
                AtomicSignedMinI32Big = 4700 => Atomic;
                AtomicSignedMinI64Little = 4701 => Atomic;
                AtomicSignedMinI64Big = 4702 => Atomic;
                AtomicSignedMaxI8 = 4703 => Atomic;
                AtomicSignedMaxI16Little = 4704 => Atomic;
                AtomicSignedMaxI16Big = 4705 => Atomic;
                AtomicSignedMaxI32Little = 4706 => Atomic;
                AtomicSignedMaxI32Big = 4707 => Atomic;
                AtomicSignedMaxI64Little = 4708 => Atomic;
                AtomicSignedMaxI64Big = 4709 => Atomic;
                AtomicUnsignedMinI8 = 4710 => Atomic;
                AtomicUnsignedMinI16Little = 4711 => Atomic;
                AtomicUnsignedMinI16Big = 4712 => Atomic;
                AtomicUnsignedMinI32Little = 4713 => Atomic;
                AtomicUnsignedMinI32Big = 4714 => Atomic;
                AtomicUnsignedMinI64Little = 4715 => Atomic;
                AtomicUnsignedMinI64Big = 4716 => Atomic;
                AtomicUnsignedMaxI8 = 4717 => Atomic;
                AtomicUnsignedMaxI16Little = 4718 => Atomic;
                AtomicUnsignedMaxI16Big = 4719 => Atomic;
                AtomicUnsignedMaxI32Little = 4720 => Atomic;
                AtomicUnsignedMaxI32Big = 4721 => Atomic;
                AtomicUnsignedMaxI64Little = 4722 => Atomic;
                AtomicUnsignedMaxI64Big = 4723 => Atomic;
                AtomicFence = 4724 => Atomic;
        }
    };
}

opcode_registry!(define_opcodes);
