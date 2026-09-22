# RNGD Register and Packed-field Specification

**목차**

- [1. Interpretation](#section-1)
- [2. Packed Records](#section-2)
- [3. PCIe Source Declarations](#section-3)
- [4. PCIe Bitfield Views](#section-4)
- [5. Hardware Configuration Parameters](#section-5)
- [6. Internal Enumeration Tables](#section-6)
- [7. Formatter Field Catalogue](#section-7)
- [8. Reference](#section-8)
- [9. Addressing and Routing Definitions](#section-9)


<a id="section-1"></a>

## 1. Interpretation

bit 0은 LSB다. packed record의 bit는 그 record 내부 기준이며 Main-relative
주소와 별개다. field 이름만으로 단위·reset·legal combination을 추정하지 않는다.
명시되지 않은 reset 및 access type은 미정이다. source-bit 목록의 불연속 범위는
별도로 표시한다. 이름에 reserved가 있거나 encoder가 MBZ를 규정한 경우만 해당
표현의 zero 규칙을 적용한다.

<a id="section-2"></a>

## 2. Packed Records

### 2.1. RegisterFileWriteMode

근거 formatter ELF VA: `0x6c791d0`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 0 | 1 | branch_write_mode | 미정 |
| 31:16 | 16 | branch_write_base | 미정 |
| 47:32 | 16 | branch_write_limit | 미정 |
| 49:48 | 2 | write_cmp_op | 미정 |
| 59:56 | 4 | write_execution_id | 미정 |
| 63:60 | 4 | write_execution_id_mask | 미정 |

### 2.2. FxpFpConvert

근거 formatter ELF VA: `0x6c794b0`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 0 | 1 | enable | 미정 |
| 5:1 | 5 | integer_width | 미정 |

### 2.3. ReduceLayerMode

근거 formatter ELF VA: `0x6c7a320`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 0 | 1 | data_path | 미정 |
| 3:2 | 2 | num_rows | 미정 |
| 5:4 | 2 | depth | 미정 |
| 10:8 | 3 | accumulation_mode | 미정 |
| 12 | 1 | acc_indexer_proceed | 미정 |
| 15:14 | 2 | fxp_shift_rounding_mode | 미정 |
| 18:16 | 3 | row0_op_mode | 미정 |
| 22:20 | 3 | row1_op_mode | 미정 |
| 39:24 | 16 | accumulation_limit | 미정 |
| 47:40 | 8 | acc_indexer_base | 미정 |

| 부가 계약 | 값 |
| --- | --- |
| named_codes.data_path.0 | Snoop |
| named_codes.data_path.1 | Blocking |
| named_codes.accumulation_mode.0 | Nop |
| named_codes.accumulation_mode.1 | AccWithReset |
| named_codes.accumulation_mode.2 | AccWithoutReset |
| named_codes.accumulation_mode.3 | ReadRow |
| named_codes.accumulation_mode.4 | ReadBroadcast |
| named_codes.acc_indexer_proceed.0 | MatchedOnly |
| named_codes.acc_indexer_proceed.1 | Always |
| named_codes.fxp_shift_rounding_mode.0 | RoundAwayFromZero |
| named_codes.fxp_shift_rounding_mode.1 | RoundToNearestEven |
| named_codes.fxp_shift_rounding_mode.2 | KeepStickyBit |
| named_codes.row_op_mode.0 | IntAdd |
| named_codes.row_op_mode.1 | IntMax |
| named_codes.row_op_mode.2 | IntMin |
| named_codes.row_op_mode.3 | FloatAdd |
| named_codes.row_op_mode.4 | FloatMax |
| named_codes.row_op_mode.5 | FloatMin |
| named_encoder | operand::ReductionMode::encode |
| named_code_evidence.scope | Static formatter labels and branch tables, not a native reduction schedule |
| named_code_evidence.row_formatter | 0x6c7a6a0 |
| named_code_evidence.row_lengths | 0x15a8f48 |
| named_code_evidence.row_relative_names | 0x15a8f78 |
| named_code_evidence.row0_dispatch | 0x15a846c |
| named_code_evidence.row1_dispatch | 0x15a8484 |
| named_code_evidence.rounding_formatter | 0x6c7a670 |
| named_code_evidence.rounding_lengths | 0x15a8f20 |
| named_code_evidence.rounding_relative_names | 0x15a8f38 |
| named_code_evidence.accumulation_formatter | 0x6c7aa70 |
| named_code_evidence.accumulation_lengths | 0x15a9018 |
| named_code_evidence.accumulation_relative_names | 0x15a9040 |
| named_code_evidence.data_path_formatter | 0x6c7a9a0 |
| named_code_evidence.indexer_proceed_formatter | 0x6c7a9d0 |

### 2.4. ParallelMemSetArg1

근거 formatter ELF VA: `0x6c7d810`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 31:0 | 32 | immediate_value | 미정 |
| 39:32 | 8 | dim1_size_log | 미정 |
| 63:40 | 24 | reserved | 미정 |

### 2.5. ParallelCopyArg1

근거 formatter ELF VA: `0x6c7d8f0`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 31:0 | 32 | destination_address | 미정 |
| 39:32 | 8 | slice_size_log | 미정 |
| 47:40 | 8 | dim1_size_log | 미정 |
| 55:48 | 8 | words_per_packet | 미정 |
| 63:56 | 8 | reserved | 미정 |

### 2.6. LoadTableArg0

근거 formatter ELF VA: `0x6c7da00`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 23:0 | 24 | fetch_base | 미정 |
| 47:24 | 24 | fetch_limit | 미정 |
| 51:48 | 4 | table_lookup_width | 미정 |
| 63:52 | 12 | table_banks | 미정 |

### 2.7. LoadTableArg1

근거 formatter ELF VA: `0x6c7db20`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 23:0 | 24 | commit_base | 미정 |
| 31:24 | 8 | topology | 미정 |
| 39:32 | 8 | slice_dim | 미정 |
| 47:40 | 8 | dim0_size | 미정 |
| 55:48 | 8 | dim1_size | 미정 |
| 63:56 | 8 | words_per_packet | 미정 |

### 2.8. ParallelMemSetArg2

근거 formatter ELF VA: `0x6c7dc60`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 15:0 | 16 | limit1 | 미정 |
| 31:16 | 16 | stride1 | 미정 |
| 63:32 | 32 | reserved | 미정 |

### 2.9. ParallelCopyArg0

근거 formatter ELF VA: `0x6c7dd30`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 31:0 | 32 | source_address_begin | 미정 |
| 63:32 | 32 | source_address_end | 미정 |

### 2.10. LoadRegisterFileArg0

근거 formatter ELF VA: `0x6c7de00`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 23:0 | 24 | fetch_base | 미정 |
| 31:24 | 8 | fetch_size | 미정 |
| 47:32 | 16 | rx_flit_count | 미정 |
| 51:48 | 4 | type_conversion | 미정 |
| 53:52 | 2 | register_file_write_mode | 미정 |
| 54 | 1 | fetch_sequencer_mode | 미정 |
| 55 | 1 | write_mac_row_interleaving | 미정 |
| 63:56 | 8 | zeropoint | 미정 |

### 2.11. LoadRegisterFileArg3

근거 formatter ELF VA: `0x6c7dfc0`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 7:0 | 8 | limit1 | 미정 |
| 15:8 | 8 | limit2 | 미정 |
| 23:16 | 8 | limit3 | 미정 |
| 31:24 | 8 | limit4 | 미정 |
| 39:32 | 8 | stride1 | 미정 |
| 47:40 | 8 | stride2 | 미정 |
| 55:48 | 8 | stride3 | 미정 |
| 63:56 | 8 | stride4 | 미정 |

### 2.12. LoadVectorRegisterFileArg0

근거 formatter ELF VA: `0x6c7e150`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 23:0 | 24 | fetch_base | 미정 |
| 31:24 | 8 | fetch_size | 미정 |
| 47:32 | 16 | rx_flit_count | 미정 |
| 51:48 | 4 | type_conversion | 미정 |
| 53:52 | 2 | reserved1 | 미정 |
| 54 | 1 | fetch_sequencer_mode | 미정 |
| 63:55 | 9 | reserved2 | 미정 |

### 2.13. LoadVectorRegisterFileArg1

근거 formatter ELF VA: `0x6c7e300`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 7:0 | 8 | topology | 미정 |
| 15:8 | 8 | slice_dim | 미정 |
| 23:16 | 8 | dim0_size | 미정 |
| 31:24 | 8 | dim1_size | 미정 |
| 47:32 | 16 | words_per_packet | 미정 |
| 63:48 | 16 | register_file_write_skip_flit_count | 미정 |

### 2.14. LoadRegisterFileArg1

근거 formatter ELF VA: `0x6c7e450`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 7:0 | 8 | topology | 미정 |
| 15:8 | 8 | slice_dim | 미정 |
| 23:16 | 8 | dim0_size | 미정 |
| 31:24 | 8 | dim1_size | 미정 |
| 39:32 | 8 | flits_per_packet | 미정 |
| 47:40 | 8 | dim0_chunk_size | 미정 |
| 57:48 | 10 | register_file_write_skip_flit_count | 미정 |
| 63:58 | 6 | interleaving_flit_count_high | 미정 |

### 2.15. LoadRegisterFileArg2

근거 formatter ELF VA: `0x6c7e600`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 11:0 | 12 | register_file_write_row_base | 미정 |
| 27:16 | 12 | register_file_write_row_count | 미정 |
| 31:28 | 4 | register_file_write_mac_rows | 미정 |
| 43:32 | 12 | register_file_write_flits_per_period | 미정 |
| 59:48 | 12 | register_file_write_valid_flits_per_period | 미정 |
| 63:60 | 4 | interleaving_flit_count_low | 미정 |

### 2.16. LoadVectorRegisterFileArg2

근거 formatter ELF VA: `0x6c7e780`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 15:0 | 16 | register_file_write_row_base | 미정 |
| 31:16 | 16 | register_file_write_row_count | 미정 |
| 39:32 | 8 | register_file_write_row_stride | 미정 |
| 63:40 | 24 | reserved | 미정 |

### 2.17. LoadVectorRegisterFileArg3

근거 formatter ELF VA: `0x6c7e880`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 7:0 | 8 | limit1 | 미정 |
| 15:8 | 8 | limit2 | 미정 |
| 23:16 | 8 | limit3 | 미정 |
| 31:24 | 8 | limit4 | 미정 |
| 39:32 | 8 | stride1 | 미정 |
| 47:40 | 8 | stride2 | 미정 |
| 55:48 | 8 | stride3 | 미정 |
| 63:56 | 8 | stride4 | 미정 |

### 2.18. LoadSfrArg0

근거 formatter ELF VA: `0x6c7eab0`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 23:0 | 24 | fetch_base | 미정 |
| 47:24 | 24 | fetch_limit | 미정 |
| 63:48 | 16 | sfr_address | 미정 |

### 2.19. LoadSfrArg1

근거 formatter ELF VA: `0x6c7eb90`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 7:0 | 8 | topology | 미정 |
| 15:8 | 8 | slice_log_size | 미정 |
| 23:16 | 8 | dim0_log_size | 미정 |
| 31:24 | 8 | dim1_log_size | 미정 |
| 39:32 | 8 | data_offset | 미정 |
| 55:40 | 16 | size | 미정 |
| 63:56 | 8 | words_per_packet | 미정 |

### 2.20. ParallelMemSetArg0

근거 formatter ELF VA: `0x6c7ed90`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 31:0 | 32 | source_address_begin | 미정 |
| 63:32 | 32 | source_address_end | 미정 |

### 2.21. LoadSfrFromMemoryArg

근거 formatter ELF VA: `0x6c7ef60`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 23:0 | 24 | address | 미정 |
| 31:24 | 8 | size | 미정 |
| 63:32 | 32 | sfr_address | 미정 |

### 2.22. CastCompactionMode

근거 formatter ELF VA: `0x6c87b30`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 2:0 | 3 | mode | 미정 |
| 7:4 | 4 | count | 미정 |

### 2.23. VectorUnitOpMode

근거 formatter ELF VA: `0x6c8af50`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 3:0 | 4 | op_mode | 미정 |
| 7:4 | 4 | arg_mode | 미정 |
| 9:8 | 2 | reg0_cmp_op | 미정 |
| 11:10 | 2 | reg1_cmp_op | 미정 |
| 13:12 | 2 | reg2_cmp_op | 미정 |
| 17:16 | 2 | rhs_or_rf_cmp_op | 미정 |
| 19:18 | 2 | acc_cmp_op | 미정 |
| 27:24 | 4 | reg0_execution_id | 미정 |
| 31:28 | 4 | reg0_execution_id_mask | 미정 |
| 35:32 | 4 | reg1_execution_id | 미정 |
| 39:36 | 4 | reg1_execution_id_mask | 미정 |
| 43:40 | 4 | reg2_execution_id | 미정 |
| 47:44 | 4 | reg2_execution_id_mask | 미정 |
| 51:48 | 4 | rhs_or_rf_execution_id | 미정 |
| 55:52 | 4 | rhs_or_rf_execution_id_mask | 미정 |
| 59:56 | 4 | acc_execution_id | 미정 |
| 63:60 | 4 | acc_execution_id_mask | 미정 |

### 2.24. MainFetchLastDimInfo

근거 formatter ELF VA: `0x6c92d20`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 31:0 | 32 | last_dim_pad_value | 미정 |
| 34:32 | 3 | last_dim | 미정 |
| 35 | 1 | pad_order | 미정 |
| 39:36 | 4 | last_dim_rightmost_valid_count_dim | 미정 |
| 46:40 | 7 | last_dim_left_pad_size | 미정 |
| 51:48 | 4 | type_conversion | 미정 |
| 54 | 1 | last_dim_left_pad_mode | 미정 |
| 63:56 | 8 | zero_point_dims | 미정 |

### 2.25. MainFetchModeIndirectTableInfo

근거 formatter ELF VA: `0x6c93300`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 1:0 | 2 | fetch_mode | 미정 |
| 5:4 | 2 | num_zero_points | 미정 |
| 15:8 | 8 | zero_point0 | 미정 |
| 23:16 | 8 | zero_point1 | 미정 |
| 26:24 | 3 | indirect_pointers_table_entry_size | 미정 |
| 31:28 | 4 | tables | 미정 |
| 53:32 | 22 | indirect_pointer_table_base | 미정 |
| 58:56 | 3 | indirect_access_dim | 미정 |
| 59 | 1 | table_base_mode | 미정 |
| 61:60 | 2 | indirect_table_pointer_size | 미정 |
| 63 | 1 | zero_point_tail_mode | 미정 |

### 2.26. DotProductEngineAccInfo

근거 formatter ELF VA: `0x6ca4550`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 15:0 | 16 | acc_limit | 미정 |
| 21:16 | 6 | acc_cols | 미정 |
| 24 | 1 | acc_reset | 미정 |
| 28 | 1 | acc_major | 미정 |

### 2.27. RegisterFileInterleaving

근거 formatter ELF VA: `0x6ca5560`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 9:0 | 10 | write_interleaving_flit_count | 미정 |

### 2.28. RegisterFileFetch

근거 formatter ELF VA: `0x6ca5830`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 1:0 | 2 | write_mode | 미정 |
| 5:2 | 4 | write_mac_rows | 미정 |
| 15:6 | 10 | write_skip_flit_count | 미정 |
| 26:16 | 11 | write_row_base | 미정 |
| 27 | 1 | write_mac_row_interleaving | 미정 |
| 39:28 | 12 | write_row_count | 미정 |
| 51:40 | 12 | write_flits_per_period | 미정 |
| 63:52 | 12 | write_valid_flits_per_period | 미정 |

### 2.29. ImmToSfrArg

근거 formatter ELF VA: `0x6c7ea10`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 31:0 | 32 | address | 미정 |
| 63:32 | 32 | size | 미정 |

| 부가 계약 | 값 |
| --- | --- |
| method | static u32 loads at offsets zero and four |

### 2.30. SetSfrFromRegisterArg

근거 formatter ELF VA: `0x6c7ee80`.

| Bits | 폭 | 필드 | Reset |
| --- | --- | --- | --- |
| 31:0 | 32 | sfr_address | 미정 |
| 39:32 | 8 | size | 미정 |

| 부가 계약 | 값 |
| --- | --- |
| method | static u32 and u8 loads at offsets zero and four |

<a id="section-3"></a>

## 3. PCIe Source Declarations

register offset과 count·page shift 같은 상수를 구별해야 한다. 열거된 수치 모두가 MMIO 주소는 아니다.

| 이름 | 값 / 식 | 소스 위치 |
| --- | --- | --- |
| PLDA_BRIDGE_VER | 0h | plda_address_map.h:1 |
| PLDA_BRIDGE_BUS | 4h | plda_address_map.h:21 |
| PLDA_BRIDGE_IMPL_IF | 8h | plda_address_map.h:22 |
| PLDA_PCIE_IF_CONF | 10h | plda_address_map.h:23 |
| PLDA_PCIE_BASIC_CONF | 14h | plda_address_map.h:25 |
| PLDA_PCIE_BASIC_STATUS | 18h | plda_address_map.h:26 |
| PLDA_PCIE_CFGCTRL | 84h | plda_address_map.h:27 |
| PLDA_PCIE_PIPE | 88h | plda_address_map.h:29 |
| PLDA_PCIE_PCI_IDS | 98h | plda_address_map.h:30 |
| PLDA_PCIE_PCI_EXT_LPM | a4h | plda_address_map.h:31 |
| PLDA_PCIE_PEX_DEV_CTL | c0h | plda_address_map.h:32 |
| PLDA_PCIE_PEX_DEV_CTL2 | c4h | plda_address_map.h:33 |
| PLDA_PCIE_PEX_LINK | c8h | plda_address_map.h:34 |
| PLDA_PCIE_PEX_SLOT | cch | plda_address_map.h:35 |
| PLDA_PCIE_PEX_SPC2 | d8h | plda_address_map.h:36 |
| PLDA_PCIE_PEX_L1SS | e0h | plda_address_map.h:37 |
| PLDA_PCIE_EQ_PRESET16_LANE0_3 | 150h | plda_address_map.h:38 |
| PLDA_PCIE_EQ_PRESET16_LANE4_7 | 154h | plda_address_map.h:39 |
| PLDA_PM_CONF_DATA_SCALE | 174h | plda_address_map.h:40 |
| PLDA_PM_CONF_DATA_REG | 174h | plda_address_map.h:41 |
| PLDA_PHY_EXT_CAP_HDR | 340h | plda_address_map.h:42 |
| PLDA_PHY_CAP | 344h | plda_address_map.h:44 |
| PLDA_PHY_CTRL | 348h | plda_address_map.h:45 |
| PLDA_PHY_STATUS | 34ch | plda_address_map.h:46 |
| PLDA_PHY_LOCAL_DATA_PARITY_MISS_STATUS | 350h | plda_address_map.h:47 |
| PLDA_PHY_RETIMER1_DATA_PARITY_MISS_STATUS | 354h | plda_address_map.h:48 |
| PLDA_PHY_RETIMER2_DATA_PARITY_MISS_STATUS | 358h | plda_address_map.h:49 |
| PLDA_EQ_TUNING1 | 35ch | plda_address_map.h:50 |
| PLDA_EQ_TUNING2 | 360h | plda_address_map.h:52 |
| PLDA_EQ_TUNING3 | 364h | plda_address_map.h:53 |
| PLDA_IMASK_LOCAL | 180h | plda_address_map.h:54 |
| PLDA_ISTATUS_LOCAL | 184h | plda_address_map.h:57 |
| PLDA_IMASK_HOST | 188h | plda_address_map.h:58 |
| PLDA_ISTATUS_HOST | 18ch | plda_address_map.h:59 |
| PLDA_IMSI_ADDR | 190h | plda_address_map.h:60 |
| PLDA_ISTATUS_MSI | 194h | plda_address_map.h:61 |
| PLDA_ISTATUS_PM | 19ch | plda_address_map.h:62 |
| PLDA_DMA_SRCPARAM | 400h | plda_address_map.h:63 |
| PLDA_DMA_DESTPARAM | 404h | plda_address_map.h:69 |
| PLDA_DMA_SRCADDR_LO | 408h | plda_address_map.h:70 |
| PLDA_DMA_SRCADDR_HI | 40ch | plda_address_map.h:71 |
| PLDA_DMA_DESTADDR_LO | 410h | plda_address_map.h:72 |
| PLDA_DMA_DESTADDR_HI | 414h | plda_address_map.h:73 |
| PLDA_DMA_LENGTH | 418h | plda_address_map.h:74 |
| PLDA_DMA_CONTROL | 41ch | plda_address_map.h:75 |
| PLDA_DMA_STATUS | 420h | plda_address_map.h:76 |
| PLDA_DMA_PRC_LENGTH | 424h | plda_address_map.h:77 |
| PLDA_DMA_SHARE_ACCESS | 428h | plda_address_map.h:78 |
| PLDA_DMA1_SHARE_ACCESS | 468h | plda_address_map.h:79 |
| PLDA_DMA2_SHARE_ACCESS | 4a8h | plda_address_map.h:80 |
| PLDA_DMA3_SHARE_ACCESS | 4e8h | plda_address_map.h:81 |
| PLDA_DMA4_SHARE_ACCESS | 528h | plda_address_map.h:82 |
| PLDA_DMA5_SHARE_ACCESS | 568h | plda_address_map.h:83 |
| PLDA_DMA6_SHARE_ACCESS | 5a8h | plda_address_map.h:84 |
| PLDA_DMA7_SHARE_ACCESS | 5e8h | plda_address_map.h:85 |
| PLDA_DMA_CH_OFFSET | 40h | plda_address_map.h:86 |
| PLDA_PAGE_SHIFT | 18h | plda_address_map.h:88 |
| PLDA_DMA_CH_NUM | 8h | plda_address_map.h:90 |
| PLDA_MSI_IRQ_NUM | 20h | plda_address_map.h:91 |
| PLDA_LOCAL_IRQ_START | 18h | plda_address_map.h:92 |
| PLDA_LOCAL_IRQ_NUM | 8h | plda_address_map.h:93 |
| PLDA_BRIDGE_PRODUCT_ID | 511h | plda_address_map.h:94 |
| PLDA_DMA_LENGTH_MAX | SZ_4G | plda_address_map.h:95 |

<a id="section-4"></a>

## 4. PCIe Bitfield Views

동일한 owner의 여러 view는 서로 다른 정수 저장 단위일 수 있다. bit offset은 해당 view의 정수 내부이며 외부 struct byte offset과 구별한다.

### 4.1. product

소스 위치: `debugfs.c:411`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 3:0 | cp_pass_flag | fh | 미정 |
| 7:4 | rsvd0 | f0h | 미정 |
| 11:8 | ft_pass_flag | f00h | 미정 |
| 15:12 | rsvd1 | f000h | 미정 |
| 19:16 | pkg_revision | f0000h | 미정 |
| 31:20 | rsvd2 | fff00000h | 미정 |

### 4.2. product

소스 위치: `debugfs.c:424`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 31:0 | es_binning_result_flash_magic | ffffffffh | 미정 |

### 4.3. lot

소스 위치: `debugfs.c:430`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 35:0 | lot_id | fffffffffh | 미정 |
| 39:36 | rsvd0 | f000000000h | 미정 |
| 44:40 | wafer_id | 1f0000000000h | 미정 |
| 47:45 | rsvd1 | e00000000000h | 미정 |
| 55:48 | die_x | ff000000000000h | 미정 |
| 63:56 | die_y | ff00000000000000h | 미정 |

### 4.4. id

소스 위치: `debugfs.c:442`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 7:0 | chip_revision_id | ffh | 미정 |
| 15:8 | device_id | ff00h | 미정 |
| 31:16 | rsvd0 | ffff0000h | 미정 |

### 4.5. id

소스 위치: `debugfs.c:452`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 15:0 | serial_no | ffffh | 미정 |
| 31:16 | rsvd1 | ffff0000h | 미정 |

### 4.6. pe_log_header

소스 위치: `debugfs_pe.c:69`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 3:0 | seq | fh | 미정 |
| 53:4 | ts | 3ffffffffffff0h | 미정 |
| 63:54 | msg_len | ffc0000000000000h | 미정 |

### 4.7. msix_int_src_status_t

소스 위치: `npu_mgmt_regs.h:34`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 7:0 | pe_int_status | ffh | 미정 |
| 23:8 | soc_int_status | ffff00h | 미정 |
| 31:24 | reserved | ff000000h | 미정 |

### 4.8. pcie_basic_status_t

소스 위치: `plda_regs.h:34`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 7:0 | link_width | ffh | 미정 |
| 13:8 | link_speed | 3f00h | 미정 |
| 23:14 | reserved | ffc000h | 미정 |
| 27:24 | max_payload | f000000h | 미정 |
| 31:28 | max_read_req_size | f0000000h | 미정 |

### 4.9. plda_pcie_dma_desc2_t

소스 위치: `plda_regs.h:54`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 0:0 | desc_status_req | 1h | 미정 |
| 3:1 | desc_type | eh | 미정 |
| 7:4 | desc_irq | f0h | 미정 |
| 31:8 | desc_page_size | ffffff00h | 미정 |

### 4.10. plda_pcie_dma_desc2_t

소스 위치: `plda_regs.h:68`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 3:0 | desc_se_cond | fh | 미정 |
| 4:4 | desc_next_ready | 10h | 미정 |
| 63:5 | desc_next_addr | ffffffffffffffe0h | 미정 |

### 4.11. plda_bridge_ver_t

소스 위치: `plda_regs.h:99`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 11:0 | version | fffh | 미정 |
| 23:12 | product_id | fff000h | 미정 |
| 27:24 | dma_num | f000000h | 미정 |
| 31:28 | rsvd | f0000000h | 미정 |

### 4.12. plda_istatus_host_t

소스 위치: `plda_regs.h:115`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 7:0 | dma_end | ffh | 미정 |
| 15:8 | dma_error | ff00h | 미정 |
| 31:16 | int_request | ffff0000h | 미정 |

### 4.13. plda_istatus_local_t

소스 위치: `plda_regs.h:128`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 7:0 | dma_end | ffh | 미정 |
| 15:8 | dma_error | ff00h | 미정 |
| 19:16 | a_atr_evt | f0000h | 미정 |
| 23:20 | p_atr_evt | f00000h | 미정 |
| 31:24 | pm_msi_int | ff000000h | 미정 |

### 4.14. plda_dma_src_param_t

소스 위치: `plda_regs.h:170`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 3:0 | src_id | fh | 미정 |
| 15:4 | rsvd | fff0h | 미정 |
| 18:16 | tlp_type | 70000h | 미정 |
| 19:19 | trans_req_no_write | 80000h | 미정 |
| 22:20 | tlp_attr | 700000h | 미정 |
| 23:23 | ecrc_forward | 800000h | 미정 |
| 26:24 | traffic_class | 7000000h | 미정 |
| 27:27 | reserved | 8000000h | 미정 |
| 31:28 | rsvd2 | f0000000h | 미정 |

### 4.15. plda_dma_dest_param_t

소스 위치: `plda_regs.h:195`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 3:0 | dst_id | fh | 미정 |
| 15:4 | rsvd | fff0h | 미정 |
| 18:16 | tlp_type | 70000h | 미정 |
| 19:19 | trans_req_no_write | 80000h | 미정 |
| 22:20 | tlp_attr | 700000h | 미정 |
| 23:23 | ecrc_forward | 800000h | 미정 |
| 26:24 | traffic_class | 7000000h | 미정 |
| 27:27 | reserved | 8000000h | 미정 |
| 31:28 | rsvd2 | f0000000h | 미정 |

### 4.16. plda_dma_control_t

소스 위치: `plda_regs.h:226`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 0:0 | start | 1h | 미정 |
| 1:1 | pause | 2h | 미정 |
| 2:2 | rsvd | 4h | 미정 |
| 3:3 | sg_mode | 8h | 미정 |
| 7:4 | se_cond | f0h | 미정 |
| 11:8 | irq_cond | f00h | 미정 |
| 13:12 | irq_interface | 3000h | 미정 |
| 22:14 | reserved | 7fc000h | 미정 |
| 23:23 | desc_updt | 800000h | 미정 |
| 25:24 | sg_type | 3000000h | 미정 |
| 28:26 | sg_id | 1c000000h | 미정 |
| 31:29 | sg2_id | e0000000h | 미정 |

### 4.17. plda_dma_status_t

소스 위치: `plda_regs.h:401`.

| Bits | 필드 | Mask | Reset |
| --- | --- | --- | --- |
| 0:0 | reach_length | 1h | 미정 |
| 1:1 | eop | 2h | 미정 |
| 2:2 | eoc | 4h | 미정 |
| 3:3 | error | 8h | 미정 |
| 4:4 | over_transfer | 10h | 미정 |
| 5:5 | rsvd | 20h | 미정 |
| 6:6 | stop_by_usr | 40h | 미정 |
| 7:7 | incorrect_end | 80h | 미정 |
| 11:8 | src_error | f00h | 미정 |
| 15:12 | rsvd2 | f000h | 미정 |
| 23:16 | dest_error | ff0000h | 미정 |
| 29:24 | desc_error | 3f000000h | 미정 |
| 31:30 | rsvd3 | c0000000h | 미정 |

<a id="section-5"></a>

## 5. Hardware Configuration Parameters

embedded default는 software 설정이며 hardware reset 값이 아니다. 파라미터의 저장 offset도 MMIO offset이 아니다.

| 필드 | 객체 offset | 기본 값 | 근거 instruction |
| --- | --- | --- | --- |
| num_pe | 0x0 | 8 | 0x6cba5e6 |
| num_registers | 0x4 | 64 | 0x6cba608 |
| size_dram | 0x8 | 6375342080 | 0x6cba634 |
| size_dram_bulk | 0x10 | 8 | 0x6cba660 |
| size_actual_sram_slice | 0x14 | 524288 | 0x6cba68c |
| size_sram_slice_address_space | 0x18 | 4194304 | 0x6cba6b8 |
| size_instruction_memory | 0x1c | 1073741824 | 0x6cba6e4 |
| num_operands | 0x20 | 8 | 0x6cba710 |
| scalar_alignment | 0x24 | 4 | 0x6cba73c |
| io_alignment | 0x28 | 64 | 0x6cba768 |
| num_tasks | 0x2c | 64 | 0x6cba794 |
| operand_queue_depth | 0x30 | 12 | 0x6cba7c0 |
| hop_cycles | 0x34 | 2 | 0x6cba7ec |
| ctrl_delay | 0x38 | 2 | 0x6cba818 |
| shift_register_width | 0x3c | 96 | 0x6cba844 |
| gat_data_width | 0x40 | 8 | 0x6cba870 |
| gat_hop_cycles | 0x44 | 3 | 0x6cba89f |
| num_slices | 0x48 | 64 | 0x6cba8ce |
| mac_width | 0x4c | 64 | 0x6cba8fd |
| mac_height | 0x50 | 8 | 0x6cba92c |
| num_table_ports | 0x54 | 16 | 0x6cba95b |
| sram_access_width | 0x58 | 8 | 0x6cba98a |
| register_file_size | 0x5c | 65536 | 0x6cba9b9 |
| accumulator_size | 0x60 | 4 | 0x6cba9e8 |
| ve_register_file_size | 0x64 | 2048 | 0x6cbaa17 |
| ve_max_access_width | 0x68 | 8 | 0x6cbaa46 |
| warmup_base | 0x6c | 20 | 0x6cbaa75 |
| fetch_network_width | 0x70 | 32 | 0x6cbaaa4 |
| sfr_io_width | 0x74 | 8 | 0x6cbaad3 |
| te_io_width | 0x78 | 8 | 0x6cbab02 |
| completion_tag_width | 0x7c | 5 | 0x6cbab31 |
| io_queue_depth | 0x80 | 32 | 0x6cbab60 |
| profiling_frequency_in_mhz | 0x84 | 1000 | 0x6cbab8f |
| num_control_networks | 0x88 | 2 | 0x6cbabbe |
| num_data_memory_networks | 0x8c | 2 | 0x6cbabed |
| tu_wait_completion_cycles | 0x90 | 0 | 0x6cbac1c |
| architecture_id | 0x94 | 1 | 0x6cbac4b |
| dram_io_lsu_issue_cycles | 0x98 | 22 | 0x6cbac7a |
| dram_io_wait_state_transition_cycles | 0x9c | 3 | 0x6cbaca9 |
| max_dram_bandwidth_per_pe | 0xa0 | 256 | 0x6cbacd8 |
| version | 0xa4 | [1,0,3] | 0x6cbad07 |
| valid_length | 0xb0 | 216 | 0x6cbad36 |
| int_acc_width | 0xb4 | 32 | 0x6cbad65 |
| fp_acc_width | 0xb8 | 32 | 0x6cbad94 |
| sub_fetch_network_width | 0xbc | 32 | 0x6cbadc3 |
| ve_register_file_cache_size | 0xc0 | 1024 | 0x6cbadf2 |
| physical_pages | 0xc4 | 16 | 0x6cbae21 |
| virtual_pages | 0xc8 | 128 | 0x6cbae50 |
| max_dram_access_width | 0xcc | 256 | 0x6cbae7f |
| num_slices_per_pe | 0xd0 | 64 | 0x6cbaeae |
| num_clusters | 0xd4 | 미정 | 0x6cbaedd |
| num_chips | 0xd8 | 미정 | 0x6cbaf0c |
| num_atu_entries | 0xdc | 미정 | 0x6cbaf3b |
| htod_scatter_io_alignment | 0xe0 | 미정 | 0x6cbaf6a |

<a id="section-6"></a>

## 6. Internal Enumeration Tables

internal tag는 hardware opcode가 아니다. mode conversion을 거쳐야 하는 값은 원본 serializer 계약을 따른다.

### 6.1. Formatter `0x6c791a0`

| Internal tag | 이름 |
| --- | --- |
| 0 | Hang |
| 1 | ToAnd |
| 2 | ToOr |
| 3 | ToXor |
| 4 | ToLshift |
| 5 | ToRshift |
| 6 | ToClusterIo |

### 6.2. Formatter `0x6c79f50`

| Internal tag | 이름 |
| --- | --- |
| 0 | Hang |
| 1 | ToAdd |
| 2 | ToLshift |
| 3 | ToMul |
| 4 | ToRshift |
| 5 | ToClusterIo |

### 6.3. Formatter `0x6c79f80`

| Internal tag | 이름 |
| --- | --- |
| 0 | Hang |
| 1 | ToFma |
| 2 | ToFpu |
| 3 | ToExp |
| 4 | ToMul0 |
| 5 | ToMul1 |
| 6 | ToClusterIo |

### 6.4. Formatter `0x6c7a670`

| Internal tag | 이름 |
| --- | --- |
| 0 | RoundAwayFromZero |
| 1 | RoundToNearestEven |
| 2 | KeepStickyBit |

### 6.5. Formatter `0x6c7a6a0`

| Internal tag | 이름 |
| --- | --- |
| 0 | IntAdd |
| 1 | IntMax |
| 2 | IntMin |
| 3 | FloatAdd |
| 4 | FloatMax |
| 5 | FloatMin |

### 6.6. Formatter `0x6c7a940`

| Internal tag | 이름 |
| --- | --- |
| 0 | Hang |
| 1 | ToAdd |
| 2 | ToMax |
| 3 | ToMin |
| 4 | ToClusterIo |

### 6.7. Formatter `0x6c7a970`

| Internal tag | 이름 |
| --- | --- |
| 0 | Nop |
| 1 | Write |
| 2 | OperandWrite |

### 6.8. Formatter `0x6c7aa70`

| Internal tag | 이름 |
| --- | --- |
| 0 | Nop |
| 1 | AccWithReset |
| 2 | AccWithoutReset |
| 3 | ReadRow |
| 4 | ReadBroadcast |

### 6.9. Formatter `0x6c7ac10`

| Internal tag | 이름 |
| --- | --- |
| 0 | Nop |
| 1 | Equal |
| 2 | Less |
| 3 | Greater |
| 4 | LessUnsigned |
| 5 | GreaterUnsigned |
| 6 | RegisterValue |

### 6.10. Formatter `0x6c7ad00`

| Internal tag | 이름 |
| --- | --- |
| 0 | Branch |
| 1 | LogicAnd |
| 2 | LogicOr |
| 3 | LogicXor |
| 4 | LogicLshift |
| 5 | LogicRshift |
| 6 | FxpAdd |
| 7 | FxpLshift |
| 8 | FxpMul |
| 9 | FxpRshift |
| 10 | FpFma |
| 11 | FpFpu |
| 12 | FpExp |
| 13 | FpMul0 |
| 14 | FpMul1 |
| 15 | ReduceFpDiv |
| 16 | ClipAdd |
| 17 | ClipMax |
| 18 | ClipMin |
| 19 | SplitLayer |
| 20 | GReduceMul |
| 21 | GReduceAdd |
| 22 | GReduceMax |
| 23 | GReduceMin |
| 24 | ReduceAccTree |
| 25 | WriteCache |
| 26 | FxpToFp |
| 27 | FpToFxp |
| 28 | Filter |
| 29 | WriteVrf |
| 30 | ConcatLayer |

<a id="section-7"></a>

## 7. Formatter Field Catalogue

ELF 함수 범위와 명명된 field 참조를 대응시킨다. 참조 주소는 field의 hardware bit 위치가 아니다.

| 함수 범위 | 이름 / 문자열 참조 |
| --- | --- |
| 0x6c713b0..0x6c713c5 | Error @ 0x6c713b3 |
| 0x6c72fa0..0x6c72fc9 | TryFromIntError @ 0x6c72fa8 |
| 0x6c791d0..0x6c79322 | RegisterFileWriteMode @ 0x6c791dd; branch_write_mode @ 0x6c7920a; branch_write_base @ 0x6c7923f; branch_write_limit @ 0x6c79270; write_cmp_op @ 0x6c7929a; write_execution_id @ 0x6c792ca; write_execution_id_mask @ 0x6c792f9 |
| 0x6c794b0..0x6c7954f | FxpFpConvert @ 0x6c794bd; enable @ 0x6c794ed; integer_width @ 0x6c79526 |
| 0x6c79570..0x6c7966b | ReadIndexerOperation @ 0x6c7957b; op_mode @ 0x6c795ab; proceed @ 0x6c795e1; indexer_update_mode @ 0x6c79610; access_unit @ 0x6c79640 |
| 0x6c79680..0x6c79710 | WriteIndexerOperation @ 0x6c79688; op_mode @ 0x6c796ea |
| 0x6c79710..0x6c797ee | VectorRegisterFileIndexer @ 0x6c7972c; limits @ 0x6c79772; strides @ 0x6c797bf |
| 0x6c79830..0x6c798aa | ExpOp @ 0x6c79840; mode @ 0x6c7985a |
| 0x6c798f0..0x6c79c4c | VectorUnitLogicClusterSource @ 0x6c798fa; and_source @ 0x6c79984; or_source @ 0x6c79a0c; xor_source @ 0x6c79a95; lshift_source @ 0x6c79b1b; rshift_source @ 0x6c79ba2; cluster_io_source @ 0x6c79c26 |
| 0x6c79c50..0x6c79f43 | VectorUnitFxpClusterSource @ 0x6c79c5a; add_source @ 0x6c79cd4; lshift_source @ 0x6c79d4d; mul_source @ 0x6c79dc6; rshift_source @ 0x6c79e3d; cluster_io_source @ 0x6c79eb2 |
| 0x6c79fc0..0x6c7a31c | VectorUnitFpClusterSource @ 0x6c79fca; fma_source @ 0x6c7a054; fpu_source @ 0x6c7a0dc; exp_source @ 0x6c7a165; mul0_source @ 0x6c7a1eb; mul1_source @ 0x6c7a272; cluster_io_source @ 0x6c7a2f6 |
| 0x6c7a320..0x6c7a66f | ReduceLayerMode @ 0x6c7a32d; data_path @ 0x6c7a35c; num_rows @ 0x6c7a392; depth @ 0x6c7a3c5; accumulation_mode @ 0x6c7a435; acc_indexer_proceed @ 0x6c7a45e; fxp_shift_rounding_mode @ 0x6c7a4c0; row0_op_mode @ 0x6c7a54e; row1_op_mode @ 0x6c7a5c5; accumulation_limit @ 0x6c7a5ec; acc_indexer_base @ 0x6c7a617 |
| 0x6c7a6d0..0x6c7a906 | VectorUnitClipClusterSource @ 0x6c7a6da; add_source @ 0x6c7a746; max_source @ 0x6c7a7b6; min_source @ 0x6c7a824; cluster_io_source @ 0x6c7a88f |
| 0x6c7aaa0..0x6c7abdf | FmaOp @ 0x6c7ab0b; mode @ 0x6c7ab25; mul_regs @ 0x6c7ab72; add_regs @ 0x6c7abae |
| 0x6c7aca0..0x6c7ace3 | InvalidBitPattern @ 0x6c7acb7 |
| 0x6c7ad30..0x6c7b066 | BranchUnitMode @ 0x6c7ad3d; mode @ 0x6c7adac; format @ 0x6c7adde; comparator_operation0 @ 0x6c7ae80; comparator_operation1 @ 0x6c7af06; comparator_operation2 @ 0x6c7af8f; comparator_operation3 @ 0x6c7b015; group_size @ 0x6c7b039 |
| 0x6c7b2e0..0x6c7b2f5 | ConvertError @ 0x6c7b2e3 |
| 0x6c7b300..0x6c7b3dc | OutOfRange @ 0x6c7b33e; AlignmentError @ 0x6c7b37e; TryFromError @ 0x6c7b3aa; ApplyError @ 0x6c7b3c3 |
| 0x6c7bd40..0x6c7bfd0 | Weight @ 0x6c7bd53; Stack @ 0x6c7bdc6; InterchipStack @ 0x6c7bde5; IO @ 0x6c7be3e; Provenance @ 0x6c7bf2c |
| 0x6c7c330..0x6c7c79a | Static @ 0x6c7c34b; Provenance @ 0x6c7c3f5 |
| 0x6c7c7a0..0x6c7c7b5 | tuple struct CompletionId @ 0x6c7c7a3 |
| 0x6c7c7c0..0x6c7c7d5 | tuple struct ChipIndex @ 0x6c7c7c3 |
| 0x6c7c7e0..0x6c7c7f5 | tuple struct TensorIndex @ 0x6c7c7e3 |
| 0x6c7c850..0x6c7c865 | struct ClusterIndex @ 0x6c7c853 |
| 0x6c7c870..0x6c7c885 | struct PeIndex @ 0x6c7c873 |
| 0x6c7c9f0..0x6c7ca19 | TryFromIntError @ 0x6c7c9f8 |
| 0x6c7d670..0x6c7d74e | Weight @ 0x6c7d696; Interchip @ 0x6c7d6e9; Stack @ 0x6c7d73c |
| 0x6c7d810..0x6c7d8e1 | ParallelMemSetArg1 @ 0x6c7d81e; immediate_value @ 0x6c7d84b; dim1_size_log @ 0x6c7d880; reserved @ 0x6c7d8b7 |
| 0x6c7d8f0..0x6c7d9fe | ParallelCopyArg1 @ 0x6c7d8fc; destination_address @ 0x6c7d929; slice_size_log @ 0x6c7d95a; dim1_size_log @ 0x6c7d988; words_per_packet @ 0x6c7d9af; reserved @ 0x6c7d9d6 |
| 0x6c7da00..0x6c7db18 | LoadTableArg0 @ 0x6c7da0f; fetch_base @ 0x6c7da46; fetch_limit @ 0x6c7da87; table_lookup_width @ 0x6c7dab3; table_banks @ 0x6c7dae9 |
| 0x6c7db20..0x6c7dc60 | LoadTableArg1 @ 0x6c7db2c; commit_base @ 0x6c7db63; topology @ 0x6c7db95; slice_dim @ 0x6c7dbc3; dim0_size @ 0x6c7dbea; dim1_size @ 0x6c7dc11; words_per_packet @ 0x6c7dc38 |
| 0x6c7dc60..0x6c7dd2b | ParallelMemSetArg2 @ 0x6c7dc6e; limit1 @ 0x6c7dc9c; stride1 @ 0x6c7dcd4; reserved @ 0x6c7dcfd |
| 0x6c7dd30..0x6c7ddcc | ParallelCopyArg0 @ 0x6c7dd3e; source_address_begin @ 0x6c7dd6b; source_address_end @ 0x6c7dda2 |
| 0x6c7de00..0x6c7dfb6 | LoadRegisterFileArg0 @ 0x6c7de0d; fetch_base @ 0x6c7de44; fetch_size @ 0x6c7de75; rx_flit_count @ 0x6c7dea6; type_conversion @ 0x6c7deeb; register_file_write_mode @ 0x6c7df13; fetch_sequencer_mode @ 0x6c7df3e; write_mac_row_interleaving @ 0x6c7df66; zeropoint @ 0x6c7df8d |
| 0x6c7dfc0..0x6c7e142 | LoadRegisterFileArg3 @ 0x6c7dfce; limit1 @ 0x6c7dff9; limit2 @ 0x6c7e02e; limit3 @ 0x6c7e055; limit4 @ 0x6c7e07c; stride1 @ 0x6c7e0a3; stride2 @ 0x6c7e0ca; stride3 @ 0x6c7e0f1; stride4 @ 0x6c7e118 |
| 0x6c7e150..0x6c7e2f8 | LoadVectorRegisterFileArg0 @ 0x6c7e160; fetch_base @ 0x6c7e197; fetch_size @ 0x6c7e1c9; rx_flit_count @ 0x6c7e1fa; type_conversion @ 0x6c7e244; reserved1 @ 0x6c7e26d; fetch_sequencer_mode @ 0x6c7e299; reserved2 @ 0x6c7e2cc |
| 0x6c7e300..0x6c7e441 | LoadVectorRegisterFileArg1 @ 0x6c7e30e; topology @ 0x6c7e339; slice_dim @ 0x6c7e36e; dim0_size @ 0x6c7e395; dim1_size @ 0x6c7e3bc; words_per_packet @ 0x6c7e3e6; register_file_write_skip_flit_count @ 0x6c7e417 |
| 0x6c7e450..0x6c7e5f2 | LoadRegisterFileArg1 @ 0x6c7e45f; topology @ 0x6c7e48b; slice_dim @ 0x6c7e4c1; dim0_size @ 0x6c7e4e9; dim1_size @ 0x6c7e511; flits_per_packet @ 0x6c7e539; dim0_chunk_size @ 0x6c7e561; register_file_write_skip_flit_count @ 0x6c7e59b; interleaving_flit_count_high @ 0x6c7e5c7 |
| 0x6c7e600..0x6c7e77f | LoadRegisterFileArg2 @ 0x6c7e60f; register_file_write_row_base @ 0x6c7e649; register_file_write_row_count @ 0x6c7e68f; register_file_write_mac_rows @ 0x6c7e6b7; register_file_write_flits_per_period @ 0x6c7e6f4; register_file_write_valid_flits_per_period @ 0x6c7e72c; interleaving_flit_count_low @ 0x6c7e754 |
| 0x6c7e780..0x6c7e880 | LoadVectorRegisterFileArg2 @ 0x6c7e78e; register_file_write_row_base @ 0x6c7e7bc; register_file_write_row_count @ 0x6c7e7f4; register_file_write_row_stride @ 0x6c7e81b; reserved @ 0x6c7e852 |
| 0x6c7e880..0x6c7ea02 | LoadVectorRegisterFileArg3 @ 0x6c7e88e; limit1 @ 0x6c7e8b9; limit2 @ 0x6c7e8ee; limit3 @ 0x6c7e915; limit4 @ 0x6c7e93c; stride1 @ 0x6c7e963; stride2 @ 0x6c7e98a; stride3 @ 0x6c7e9b1; stride4 @ 0x6c7e9d8 |
| 0x6c7ea10..0x6c7eaac | ImmToSfrArg @ 0x6c7ea1e; address @ 0x6c7ea4b; size @ 0x6c7ea82 |
| 0x6c7eab0..0x6c7eb8e | LoadSfrArg0 @ 0x6c7eabe; fetch_base @ 0x6c7eaf5; fetch_limit @ 0x6c7eb36; sfr_address @ 0x6c7eb60 |
| 0x6c7eb90..0x6c7ecf2 | LoadSfrArg1 @ 0x6c7eb9e; topology @ 0x6c7ebc9; slice_log_size @ 0x6c7ebfe; dim0_log_size @ 0x6c7ec25; dim1_log_size @ 0x6c7ec4c; data_offset @ 0x6c7ec73; size @ 0x6c7ec9d; words_per_packet @ 0x6c7ecc8 |
| 0x6c7ed90..0x6c7ee2c | ParallelMemSetArg0 @ 0x6c7ed9e; source_address_begin @ 0x6c7edcb; source_address_end @ 0x6c7ee02 |
| 0x6c7ee30..0x6c7ee73 | InvalidBitPattern @ 0x6c7ee47 |
| 0x6c7ee80..0x6c7ef51 | SetSfrFromRegisterArg @ 0x6c7ee8e; sfr_address @ 0x6c7eebb; size @ 0x6c7eef0; reserved @ 0x6c7ef27 |
| 0x6c7ef60..0x6c7f031 | LoadSfrFromMemoryArg @ 0x6c7ef6e; address @ 0x6c7efa5; size @ 0x6c7efda; sfr_address @ 0x6c7f007 |
| 0x6c7fe00..0x6c800d5 | Unknown @ 0x6c7fe13; Host @ 0x6c7fe8c; Dram @ 0x6c7feac; Spm @ 0x6c7fecc; Sram @ 0x6c7feec; Trf @ 0x6c7ff08; Vrf @ 0x6c7ff24; Acc @ 0x6c7ff40; VAcc @ 0x6c7ff62 |
| 0x6c800e0..0x6c801d0 | Main @ 0x6c800f3; Sub @ 0x6c80149 |
| 0x6c801e0..0x6c801f5 | enum BufferType @ 0x6c801e3 |
| 0x6c81590..0x6c815b9 | TryFromSliceError @ 0x6c81598 |
| 0x6c85030..0x6c850b3 | Error @ 0x6c8503c; msg @ 0x6c8505b; source @ 0x6c85084 |
| 0x6c85120..0x6c85149 | TryFromIntError @ 0x6c85128 |
| 0x6c87890..0x6c878a5 | struct SliceBitmap @ 0x6c87893 |
| 0x6c878b0..0x6c87afe | OriginalAxisDims @ 0x6c878bf; lowered_dim0 @ 0x6c878ef; lowered_dim1 @ 0x6c87925; lowered_dim2 @ 0x6c87952; lowered_dim3 @ 0x6c8797a; lowered_dim4 @ 0x6c879a7; lowered_dim5 @ 0x6c879cf; lowered_dim6 @ 0x6c879fc; lowered_dim7 @ 0x6c87a24; partition0 @ 0x6c87a51; partition1 @ 0x6c87a7c; partition2 @ 0x6c87aa7; partition3 @ 0x6c87ad3 |
| 0x6c87b30..0x6c87bc9 | CastCompactionMode @ 0x6c87b3b; mode @ 0x6c87b6b; count @ 0x6c87b9e |
| 0x6c87c20..0x6c87c49 | TryFromIntError @ 0x6c87c28 |
| 0x6c87f70..0x6c88097 | CompactionMode @ 0x6c87f7b; compaction_mode @ 0x6c87fdf; compaction_cmp_op @ 0x6c88011; compaction_execution_id @ 0x6c88041; compaction_execution_id_mask @ 0x6c88070 |
| 0x6c881f0..0x6c88233 | InvalidBitPattern @ 0x6c88207 |
| 0x6c88240..0x6c88492 | VectorRouteUnitSource @ 0x6c8824a; ve_data_io_source @ 0x6c882be; gacc_out_source @ 0x6c88333; reduce_unit_source @ 0x6c883aa; arith_unit_source @ 0x6c8841b |
| 0x6c884a0..0x6c884e3 | InsufficientSequencerEntries @ 0x6c884b7 |
| 0x6c88520..0x6c88549 | TryFromSliceError @ 0x6c88528 |
| 0x6c8ae30..0x6c8af4f | VectorFpUnitOp @ 0x6c8ae46; mode @ 0x6c8ae60; regs @ 0x6c8aead |
| 0x6c8af50..0x6c8b27d | VectorUnitOpMode @ 0x6c8af5f; op_mode @ 0x6c8af8f; arg_mode @ 0x6c8afc5; reg0_cmp_op @ 0x6c8aff2; reg1_cmp_op @ 0x6c8b024; reg2_cmp_op @ 0x6c8b050; rhs_or_rf_cmp_op @ 0x6c8b07d; acc_cmp_op @ 0x6c8b0a9; reg0_execution_id @ 0x6c8b0d6; reg0_execution_id_mask @ 0x6c8b0fe; reg1_execution_id @ 0x6c8b12b; reg1_execution_id_mask @ 0x6c8b153; reg2_execution_id @ 0x6c8b180; reg2_execution_id_mask @ 0x6c8b1a8; rhs_or_rf_execution_id @ 0x6c8b1d5; rhs_or_rf_execution_id_mask @ 0x6c8b1fd; acc_execution_id @ 0x6c8b22a; acc_execution_id_mask @ 0x6c8b252 |
| 0x6c8b280..0x6c8b330 | VectorUnitOp @ 0x6c8b2bf; mode @ 0x6c8b2dc; regs @ 0x6c8b2ff |
| 0x6c8b330..0x6c8b3eb | VectorUnitOp @ 0x6c8b37d; mode @ 0x6c8b397; regs @ 0x6c8b3ba |
| 0x6c8b400..0x6c8b415 | OutOfBounds @ 0x6c8b403 |
| 0x6c8c2e0..0x6c8c323 | InvalidBitPattern @ 0x6c8c2f7 |
| 0x6c8c330..0x6c8c623 | VectorReduceUnitClusterSource @ 0x6c8c33a; add_source @ 0x6c8c3b4; max_source @ 0x6c8c42d; min_source @ 0x6c8c4a6; mul_source @ 0x6c8c51d; cluster_io_source @ 0x6c8c592 |
| 0x6c8eed0..0x6c8f02f | FirstHalf @ 0x6c8eee2; SecondHalf @ 0x6c8ef6a; Full @ 0x6c8ef86 |
| 0x6c91140..0x6c91155 | struct TensorDmaDescriptor @ 0x6c91143 |
| 0x6c91260..0x6c912a3 | TryFromReprError @ 0x6c91277 |
| 0x6c92d20..0x6c92ed3 | MainFetchLastDimInfo @ 0x6c92d2d; last_dim_pad_value @ 0x6c92d5a; last_dim @ 0x6c92d91; pad_order @ 0x6c92dc3; last_dim_rightmost_valid_count_dim @ 0x6c92deb; last_dim_left_pad_size @ 0x6c92e15; type_conversion @ 0x6c92e56; last_dim_left_pad_mode @ 0x6c92e7f; zero_point_dims @ 0x6c92ea6 |
| 0x6c92ef0..0x6c92f90 | MainFetchTopologyChannelInfo @ 0x6c92efd; topology @ 0x6c92f2d; channel_config @ 0x6c92f67 |
| 0x6c93210..0x6c93272 | ZeroPointDims @ 0x6c9321a; bitmap @ 0x6c93245 |
| 0x6c932b0..0x6c932f3 | InvalidBitPattern @ 0x6c932c7 |
| 0x6c93300..0x6c9353e | MainFetchModeIndirectTableInfo @ 0x6c9330d; fetch_mode @ 0x6c9333d; num_zero_points @ 0x6c93374; zero_point0 @ 0x6c933a3; zero_point1 @ 0x6c933cb; indirect_pointers_table_entry_size @ 0x6c933f8; tables @ 0x6c93420; indirect_pointer_table_base @ 0x6c93462; indirect_access_dim @ 0x6c93493; table_base_mode @ 0x6c934be; indirect_table_pointer_size @ 0x6c934e9; zero_point_tail_mode @ 0x6c93511 |
| 0x6c959e0..0x6c95a43 | Indexer @ 0x6c95a10 |
| 0x6c95a50..0x6c95ab3 | SequencerConfig @ 0x6c95a80 |
| 0x6c95ac0..0x6c95b26 | SequencerConfig @ 0x6c95af3 |
| 0x6c95b30..0x6c95b73 | IterationConfig @ 0x6c95b47 |
| 0x6c9d6d0..0x6c9d6e5 | Error @ 0x6c9d6d3 |
| 0x6c9ff00..0x6ca00a2 | MainCommitUnit @ 0x6c9ff47; type_conversion @ 0x6c9ff64; base @ 0x6c9ff89; in_size @ 0x6c9ffa7; size @ 0x6c9ffc8; limits @ 0x6ca000e; strides @ 0x6ca0054; slice_enable_bitmap_mask @ 0x6ca006e |
| 0x6ca00b0..0x6ca019f | TransposeEngine @ 0x6ca00e2; fetch_in_cols @ 0x6ca00fc; fetch_in_rows @ 0x6ca0124; fetch_out_rows @ 0x6ca013e; data_type @ 0x6ca0158; fetch_in_width_shift @ 0x6ca0172 |
| 0x6ca01a0..0x6ca0c64 | MainRegisterMap @ 0x6ca01af; fetch_unit @ 0x6ca01c7; data_path_route_main_context @ 0x6ca01f1; data_path_route_channel_config @ 0x6ca0214; dot_product_engine @ 0x6ca0252; dot_product_engine @ 0x6ca029d; transpose_engine @ 0x6ca02d7; commit_unit @ 0x6ca0340; vector_route_unit @ 0x6ca0378; vector_route_unit @ 0x6ca03bb; vector_reduce_unit @ 0x6ca04bf; vector_arithmetic_unit @ 0x6ca0bdf; vector_arithmetic_unit @ 0x6ca0c03 |
| 0x6ca0c70..0x6ca1186 | DotProductEngine @ 0x6ca0d85; reg_indexer_base @ 0x6ca0da2; acc_indexer_base @ 0x6ca0dca; flits_per_input @ 0x6ca0de4; feed_input_transpose @ 0x6ca0e05; initial_shift_dim @ 0x6ca0e1f; shift_stride @ 0x6ca0e39; pop_dim @ 0x6ca0e53; shift_dim @ 0x6ca0e6d; channel_config @ 0x6ca0e87; feed_data_type @ 0x6ca0ea1; initial_shift_elements @ 0x6ca0ef6; iter_seq_limits @ 0x6ca0f4e; reg_indexer_strides @ 0x6ca0f9f; acc_indexer_strides @ 0x6ca0ff0; acc_info @ 0x6ca100d; acc_init_value @ 0x6ca102b; mac_tree_operation @ 0x6ca104c; mac_tree_depth @ 0x6ca1069; mac_tree_types @ 0x6ca1086; mac_rows @ 0x6ca10a3; fp_ieee_nan_multiplication @ 0x6ca10c0; fxp_shift_rounding_mode @ 0x6ca10dd; reg_types @ 0x6ca10fa; reg_read_log_size @ 0x6ca1117; reg_read_mode @ 0x6ca1134; reg_read_cache_mode @ 0x6ca1151 |
| 0x6ca40c0..0x6ca4170 | VectorReduceUnit @ 0x6ca410a |
| 0x6ca4170..0x6ca454f | VectorRouteUnit @ 0x6ca4200; vector_route_unit_source @ 0x6ca421d; valid_generator_mode @ 0x6ca4240; route_mask @ 0x6ca4261; route_group_size @ 0x6ca427b; index_base @ 0x6ca4295; index_limits @ 0x6ca42eb; index_strides @ 0x6ca4340; lowered_limit @ 0x6ca438a; lowered_stride @ 0x6ca43d4; original_dim @ 0x6ca43f1; original_valid_count @ 0x6ca4443; slice_mask @ 0x6ca4494; slice_match @ 0x6ca44de; compaction_mode @ 0x6ca44fb; cast_compaction_mode @ 0x6ca4519 |
| 0x6ca4550..0x6ca464b | DotProductEngineAccInfo @ 0x6ca455d; acc_limit @ 0x6ca458c; acc_cols @ 0x6ca45c2; acc_reset @ 0x6ca45f6; acc_major @ 0x6ca4622 |
| 0x6ca4790..0x6ca4b11 | MainFetchUnit @ 0x6ca483b; mode_indirect_table @ 0x6ca4858; last_dim_info @ 0x6ca487d; last_dim_rightmost_valid_count @ 0x6ca48d6; base @ 0x6ca48fa; size @ 0x6ca491b; limits @ 0x6ca4970; strides @ 0x6ca49c1; flit_count @ 0x6ca49de; words_per_packet @ 0x6ca49f8; zero_point_fetch_limit @ 0x6ca4a19; fetch_network_topology_channel @ 0x6ca4a33; outer_size_log @ 0x6ca4a51; outer_dim0_size_log @ 0x6ca4a6b; outer_dim1_size_log @ 0x6ca4a85; outer_dim0_chunk_size @ 0x6ca4a9f; outer_dim1_chunk_size @ 0x6ca4ab9; custom_snoop_bitmap_mask @ 0x6ca4ad6 |
| 0x6ca4b50..0x6ca4b79 | TryFromIntError @ 0x6ca4b58 |
| 0x6ca4c20..0x6ca4c64 | Some @ 0x6ca4c2e; None @ 0x6ca4c4f |
| 0x6ca4d00..0x6ca5554 | VectorArithmeticUnit @ 0x6ca4f15; branch_mode @ 0x6ca4f32; branch_read_base @ 0x6ca4f55; branch_read_limit @ 0x6ca4f76; branch_scalar_registers @ 0x6ca4fcb; rf_write_mode @ 0x6ca4fef; logic_destination @ 0x6ca500d; logic_and @ 0x6ca502b; logic_or @ 0x6ca504c; logic_xor @ 0x6ca5066; logic_lshift @ 0x6ca5080; logic_rshift @ 0x6ca509a; fxp_destination @ 0x6ca50b4; fxp_add @ 0x6ca50d2; fxp_lshift @ 0x6ca50ec; fxp_mul @ 0x6ca5106; fxp_rshift @ 0x6ca5120; fp_destination @ 0x6ca513a; fp_fma @ 0x6ca515b; fp_fpu @ 0x6ca517c; fp_exp @ 0x6ca51a0; fp_mul0 @ 0x6ca51c1; fp_mul1 @ 0x6ca51de; reduce_mode @ 0x6ca51fb; accumulation_init @ 0x6ca5253; acc_indexer_limits @ 0x6ca52a7; acc_indexer_strides @ 0x6ca52fb; fp_div @ 0x6ca5318; fxp_to_fp_mode @ 0x6ca5335; fp_to_fxp_mode @ 0x6ca5359; split_layer_mode @ 0x6ca5376; concat_layer_mode @ 0x6ca539a; clip_destination @ 0x6ca53b7; clip_add @ 0x6ca53d8; clip_max @ 0x6ca53f5; clip_min @ 0x6ca5412; indexer_modules @ 0x6ca5466; read_indexer_operations @ 0x6ca5483; write_indexer_operation @ 0x6ca54a4; indexer_base @ 0x6ca54fc; indexers @ 0x6ca5519 |
| 0x6ca5560..0x6ca55d1 | RegisterFileInterleaving @ 0x6ca556a; write_interleaving_flit_count @ 0x6ca55a4 |
| 0x6ca5730..0x6ca57f1 | RngdIndex @ 0x6ca57c2 |
| 0x6ca5800..0x6ca5829 | TryFromSliceError @ 0x6ca5808 |
| 0x6ca5830..0x6ca5a12 | RegisterFileFetch @ 0x6ca5841; write_mode @ 0x6ca5872; write_mac_rows @ 0x6ca58ac; write_skip_flit_count @ 0x6ca58df; write_row_base @ 0x6ca591e; write_mac_row_interleaving @ 0x6ca5949; write_row_count @ 0x6ca597b; write_flits_per_period @ 0x6ca59b3; write_valid_flits_per_period @ 0x6ca59e5 |
| 0x6cb5880..0x6cb633b | Config @ 0x6cb5890; num_pe @ 0x6cb58f0; num_registers @ 0x6cb59ae; size_dram @ 0x6cb5a6e; size_dram_bulk @ 0x6cb5a8d; size_actual_sram_slice @ 0x6cb5b4d; size_sram_slice_address_space @ 0x6cb5b70; size_instruction_memory @ 0x6cb5b93; num_operands @ 0x6cb5bb6; scalar_alignment @ 0x6cb5bd9; io_alignment @ 0x6cb5bfc; num_tasks @ 0x6cb5c1f; operand_queue_depth @ 0x6cb5c42; hop_cycles @ 0x6cb5c65; ctrl_delay @ 0x6cb5c88; shift_register_width @ 0x6cb5cab; gat_data_width @ 0x6cb5cce; gat_hop_cycles @ 0x6cb5cf1; num_slices @ 0x6cb5d14; mac_width @ 0x6cb5d37; mac_height @ 0x6cb5d5a; num_table_ports @ 0x6cb5d7d; sram_access_width @ 0x6cb5da0; register_file_size @ 0x6cb5dc3; accumulator_size @ 0x6cb5de6; ve_register_file_size @ 0x6cb5e09; ve_max_access_width @ 0x6cb5e2c; warmup_base @ 0x6cb5e4f; fetch_network_width @ 0x6cb5e72; sfr_io_width @ 0x6cb5e95; te_io_width @ 0x6cb5eb8; completion_tag_width @ 0x6cb5edb; io_queue_depth @ 0x6cb5f01; profiling_frequency_in_mhz @ 0x6cb5f27; num_control_networks @ 0x6cb5f4d; num_data_memory_networks @ 0x6cb5f73; tu_wait_completion_cycles @ 0x6cb5f99; architecture_id @ 0x6cb5fbf; dram_io_lsu_issue_cycles @ 0x6cb5fe5; dram_io_wait_state_transition_cycles @ 0x6cb600b; max_dram_bandwidth_per_pe @ 0x6cb6031; version @ 0x6cb6057; valid_length @ 0x6cb607d; int_acc_width @ 0x6cb60a3; fp_acc_width @ 0x6cb60c9; sub_fetch_network_width @ 0x6cb60ef; ve_register_file_cache_size @ 0x6cb6115; physical_pages @ 0x6cb613b; virtual_pages @ 0x6cb6161; max_dram_access_width @ 0x6cb6187; num_slices_per_pe @ 0x6cb61ad; num_clusters @ 0x6cb61d3; num_chips @ 0x6cb61f9; num_atu_entries @ 0x6cb621f; htod_scatter_io_alignment @ 0x6cb6241 |
| 0x6cba1e0..0x6cbb880 | NPU_GLOBAL_CONFIG_PATH @ 0x6cba1f4; NVP_CONFIG_PATH @ 0x6cba220; num_pe @ 0x6cba5dc; num_registers @ 0x6cba60d; size_dram @ 0x6cba639; size_dram_bulk @ 0x6cba665; size_actual_sram_slice @ 0x6cba691; size_sram_slice_address_space @ 0x6cba6bd; size_instruction_memory @ 0x6cba6e9; num_operands @ 0x6cba715; scalar_alignment @ 0x6cba741; io_alignment @ 0x6cba76d; num_tasks @ 0x6cba799; operand_queue_depth @ 0x6cba7c5; hop_cycles @ 0x6cba7f1; ctrl_delay @ 0x6cba81d; shift_register_width @ 0x6cba849; gat_data_width @ 0x6cba878; gat_hop_cycles @ 0x6cba8a7; num_slices @ 0x6cba8d6; mac_width @ 0x6cba905; mac_height @ 0x6cba934; num_table_ports @ 0x6cba963; sram_access_width @ 0x6cba992; register_file_size @ 0x6cba9c1; accumulator_size @ 0x6cba9f0; ve_register_file_size @ 0x6cbaa1f; ve_max_access_width @ 0x6cbaa4e; warmup_base @ 0x6cbaa7d; fetch_network_width @ 0x6cbaaac; sfr_io_width @ 0x6cbaadb; te_io_width @ 0x6cbab0a; completion_tag_width @ 0x6cbab39; io_queue_depth @ 0x6cbab68; profiling_frequency_in_mhz @ 0x6cbab97; num_control_networks @ 0x6cbabc6; num_data_memory_networks @ 0x6cbabf5; tu_wait_completion_cycles @ 0x6cbac24; architecture_id @ 0x6cbac53; dram_io_lsu_issue_cycles @ 0x6cbac82; dram_io_wait_state_transition_cycles @ 0x6cbacb1; max_dram_bandwidth_per_pe @ 0x6cbace0; version @ 0x6cbad0f; valid_length @ 0x6cbad3e; int_acc_width @ 0x6cbad6d; fp_acc_width @ 0x6cbad9c; sub_fetch_network_width @ 0x6cbadcb; ve_register_file_cache_size @ 0x6cbadfa; physical_pages @ 0x6cbae29; virtual_pages @ 0x6cbae58; max_dram_access_width @ 0x6cbae87; num_slices_per_pe @ 0x6cbaeb6; num_clusters @ 0x6cbaee5; num_chips @ 0x6cbaf14; num_atu_entries @ 0x6cbaf43; htod_scatter_io_alignment @ 0x6cbaf72 |
| 0x6cbc2a0..0x6cbc2b5 | field identifier @ 0x6cbc2a3 |
| 0x6cbc2c0..0x6cbd570 | Config @ 0x6cbd2de |
| 0x6cbd5e0..0x6cbd5f5 | struct Config @ 0x6cbd5e3 |

<a id="section-8"></a>

## 8. Reference

- [rngd-packed-fields.json](../../../tests/reference/rngd-packed-fields.json)
- [rngd-control-source.json](../../../tests/reference/rngd-control-source.json)
- [rngd-hardware-config.json](../../../tests/reference/rngd-hardware-config.json)
- [rngd-static-analysis.json](../../../tests/reference/rngd-static-analysis.json)
- [rngd-field-catalog.json](../../../tests/reference/rngd-field-catalog.json)

<a id="section-9"></a>

## 9. Addressing and Routing Definitions

이 절의 객체 tag·ELF 주소와 hardware field를 구별한다. 함수 주소와 store 위치는 분석 근거이며 device MMIO 주소가 아니다.

### 9.1. Element Type Width

근거: [rngd-element-offset.json](../../../tests/reference/rngd-element-offset.json).

| 계약 / field 경로 | 값 |
| --- | --- |
| conversion | 0x6a0ae00 |
| scalar_size_helper | 0x6a0a2d0 |
| widths_by_type_tag | [4,2,2,1,1,0.5,1,8,1,0.5,null,1,null,1,2,4,8,1,1,4,0.5,1,1,8] |

### 9.2. Last Dimension and Conversion

근거: [rngd-last-dimension.json](../../../tests/reference/rngd-last-dimension.json).

| 계약 / field 경로 | 값 |
| --- | --- |
| formatter | 0x6c92d20 |
| conversion_names | ["None","Int4ToInt5","Int4ToInt32","Int8ToInt9","Int8ToInt32","Int16ToInt32","Float8e4m3ToFloat32","Float8e5m2ToFloat32","Bfloat16ToFloat32","Float16ToFloat32","Float32ToBfloat16","Int4ToInt9","Int16ToInt9","Float8e4m3ToBfloat16","Float8e5m2ToBfloat16"] |
| fields[0].name | last_dim_pad_value |
| fields[0].bit | 0 |
| fields[0].width | 32 |
| fields[1].name | last_dim |
| fields[1].bit | 32 |
| fields[1].width | 3 |
| fields[2].name | pad_order |
| fields[2].bit | 35 |
| fields[2].width | 1 |
| fields[3].name | last_dim_rightmost_valid_count_dim |
| fields[3].bit | 36 |
| fields[3].width | 4 |
| fields[4].name | last_dim_left_pad_size |
| fields[4].bit | 40 |
| fields[4].width | 7 |
| fields[5].name | type_conversion |
| fields[5].bit | 48 |
| fields[5].width | 4 |
| fields[6].name | last_dim_left_pad_mode |
| fields[6].bit | 54 |
| fields[6].width | 1 |
| fields[7].name | zero_point_dims |
| fields[7].bit | 56 |
| fields[7].width | 8 |
| no_special_dimension_word | 0x0000008000000000 |
| rightmost_valid_count | 0xffffffffffffffff |

### 9.3. Fetch Group Selection

근거: [rngd-fetch-volume.json](../../../tests/reference/rngd-fetch-volume.json).

| 계약 / field 경로 | 값 |
| --- | --- |
| entry | 0x6bdd6e0 |
| selected_group_tag | 5 |
| external_hooks.0x72463d0 | _RNvCs7urVXOUFJf8_7___rustc35___rust_no_alloc_shim_is_unstable_v2 |
| external_hooks.0x7245c60 | _RNvCs7urVXOUFJf8_7___rustc12___rust_alloc |
| external_hooks.0x7245cc8 | _RNvCs7urVXOUFJf8_7___rustc14___rust_dealloc |

### 9.4. Main Route Fields

근거: [rngd-main-routing.json](../../../tests/reference/rngd-main-routing.json).

| 계약 / field 경로 | 값 |
| --- | --- |
| fragments[0] | ["0x63ada20","0x63ada43"] |
| fragments[1] | ["0x1d5190e","0x1d51926"] |
| fragments[2] | ["0x1d51967","0x1d51996"] |
| field_offsets | [88,128,132] |

### 9.5. Vector Route Selectors

근거: [rngd-vector-route.json](../../../tests/reference/rngd-vector-route.json).

| 계약 / field 경로 | 값 |
| --- | --- |
| formatter | 0x6c88240 |
| fields | ["ve_data_io_source","gacc_out_source","reduce_unit_source","arith_unit_source"] |
| selectors.0 | Null |
| selectors.1 | FromDataPath |
| selectors.2 | FromReduceChannel |
| selectors.3 | FromDistributeChannel |
| selectors.4 | FromVRU |
| selectors.5 | FromVAU |

### 9.6. Direct Network Metadata

근거: [rngd-direct-network.json](../../../tests/reference/rngd-direct-network.json).

| 계약 / field 경로 | 값 |
| --- | --- |
| source_discriminant | 0x8000000000000000 |
| name | Direct |
| topology | 0 |
| dimensions | [1,1] |
| chunk | 1 |

### 9.7. Commit Conversion

근거: [rngd-commit.json](../../../tests/reference/rngd-commit.json).

| 계약 / field 경로 | 값 |
| --- | --- |
| constructor | 0x6c893d0 |
| complete_block_bytes | 96 |
| conversion_names | ["NoCommitConversion","CommitF32ToBf16","CommitF32ToBf16Relu"] |

### 9.8. Fixed-point Route and Mode Mapping

근거: [rngd-fxp-sources.json](../../../tests/reference/rngd-fxp-sources.json).

| 계약 / field 경로 | 값 |
| --- | --- |
| rows[0].field | add_source |
| rows[0].start | 0x6c79c71 |
| rows[0].end | 0x6c79cc8 |
| rows[0].low_bit | 0 |
| rows[0].cases_passed | 192 |
| rows[1].field | lshift_source |
| rows[1].start | 0x6c79ceb |
| rows[1].end | 0x6c79d41 |
| rows[1].low_bit | 4 |
| rows[1].cases_passed | 192 |
| rows[2].field | mul_source |
| rows[2].start | 0x6c79d62 |
| rows[2].end | 0x6c79dba |
| rows[2].low_bit | 8 |
| rows[2].cases_passed | 192 |
| rows[3].field | rshift_source |
| rows[3].start | 0x6c79ddb |
| rows[3].end | 0x6c79e31 |
| rows[3].low_bit | 12 |
| rows[3].cases_passed | 192 |
| rows[4].field | cluster_io_source |
| rows[4].start | 0x6c79e52 |
| rows[4].end | 0x6c79ea6 |
| rows[4].low_bit | 16 |
| rows[4].cases_passed | 192 |
| shift_mode_cases[0].direction | left |
| shift_mode_cases[0].input_tag | 0 |
| shift_mode_cases[0].mode | 2 |
| shift_mode_cases[1].direction | left |
| shift_mode_cases[1].input_tag | 1 |
| shift_mode_cases[1].mode | 1 |
| shift_mode_cases[2].direction | right |
| shift_mode_cases[2].input_tag | 0 |
| shift_mode_cases[2].mode | 2 |
| shift_mode_cases[3].direction | right |
| shift_mode_cases[3].input_tag | 1 |
| shift_mode_cases[3].mode | 1 |
| shift_mode_cases[4].direction | right |
| shift_mode_cases[4].input_tag | 2 |
| shift_mode_cases[4].mode | 3 |
| add_mode_cases[0].subtract | False |
| add_mode_cases[0].saturated | False |
| add_mode_cases[0].mode | 1 |
| add_mode_cases[1].subtract | False |
| add_mode_cases[1].saturated | True |
| add_mode_cases[1].mode | 2 |
| add_mode_cases[2].subtract | True |
| add_mode_cases[2].saturated | False |
| add_mode_cases[2].mode | 3 |
| add_mode_cases[3].subtract | True |
| add_mode_cases[3].saturated | True |
| add_mode_cases[3].mode | 4 |
| multiply_mode_cases[0].input_tag | 0 |
| multiply_mode_cases[0].name | Fixedpoint |
| multiply_mode_cases[0].mode | 1 |
| multiply_mode_cases[1].input_tag | 1 |
| multiply_mode_cases[1].name | Integer |
| multiply_mode_cases[1].mode | 2 |

### 9.9. Vector Object Layout

근거: [rngd-static-analysis.json](../../../tests/reference/rngd-static-analysis.json).

| 계약 / field 경로 | 값 |
| --- | --- |
| fields.VectorUnitOpMode.op_mode[0].string_address | 0x136f25c |
| fields.VectorUnitOpMode.op_mode[0].lea_candidates | ["0x1d14c1c","0x1d14c7c","0x1d14cdc","0x1d14d3c","0x1d14d9c","0x1d14e01","0x1d14e61","0x1d14ec1","0x1d14f1c","0x1d14f7c","0x1d14fe1","0x1d1503c","0x1d1509c","0x1d15101","0x1d15161","0x1d151bc","0x1d1521c","0x1d1527c","0x1d152e1","0x1d1533c","0x1d1539c","0x1d15401","0x1d1545c","0x1d154bc","0x1d1551c","0x1d15579","0x1d15664","0x1d156a7","0x1d2fed2","0x1d302a8","0x1d303f2","0x1d30522","0x1d30652","0x1d307b3","0x1d3089f","0x1d65496","0x1d654bb","0x1d66b53"] |
| fields.VectorUnitOpMode.op_mode[1].string_address | 0x158750e |
| fields.VectorUnitOpMode.op_mode[1].lea_candidates | ["0x64203b7"] |
| fields.VectorUnitOpMode.reg0_cmp_op[0].string_address | 0x15aa57f |
| fields.VectorUnitOpMode.reg0_cmp_op[0].lea_candidates | ["0x6c88cb4"] |
| fields.VectorUnitOpMode.reg1_cmp_op[0].string_address | 0x15aa63e |
| fields.VectorUnitOpMode.reg1_cmp_op[0].lea_candidates | ["0x6c890a5"] |
| fields.VectorUnitOpMode.reg2_cmp_op[0].string_address | 0x15aa6fd |
| fields.VectorUnitOpMode.reg2_cmp_op[0].lea_candidates | ["0x6c89045"] |
| fields.VectorUnitOpMode.rhs_or_rf_cmp_op[0].string_address | 0x15aa878 |
| fields.VectorUnitOpMode.rhs_or_rf_cmp_op[0].lea_candidates | ["0x6c88f79"] |
| fields.VectorUnitOpMode.acc_cmp_op[0].string_address | 0x15aa7bc |
| fields.VectorUnitOpMode.acc_cmp_op[0].lea_candidates | ["0x6c88fdf"] |
| fields.LoadSfrArg0.fetch_base[0].string_address | 0x134fa6c |
| fields.LoadSfrArg0.fetch_base[0].lea_candidates | ["0x1923e79"] |
| fields.LoadSfrArg0.fetch_limit[0].string_address | 0x134faa0 |
| fields.LoadSfrArg0.fetch_limit[0].lea_candidates | ["0x1923e8e"] |
| fields.LoadRegisterFileArg0.fetch_base[0].string_address | 0x1584e77 |
| fields.LoadRegisterFileArg0.fetch_base[0].lea_candidates | ["0x63ab8a5","0x63af21d"] |
| fields.LoadRegisterFileArg0.fetch_base[1].string_address | 0x1587e3d |
| fields.LoadRegisterFileArg0.fetch_base[1].lea_candidates | ["0x63da5db"] |
| fields.LoadRegisterFileArg2.register_file_write_row_base[0].string_address | 0x1584f0a |
| fields.LoadRegisterFileArg2.register_file_write_row_base[0].lea_candidates | ["0x63ab8ef","0x63af2e7"] |
| fields.LoadRegisterFileArg2.register_file_write_row_base[1].string_address | 0x1587f1f |
| fields.LoadRegisterFileArg2.register_file_write_row_base[1].lea_candidates | ["0x63da6bf"] |
| fields.LoadRegisterFileArg2.register_file_write_row_count[0].string_address | 0x1584f59 |
| fields.LoadRegisterFileArg2.register_file_write_row_count[0].lea_candidates | ["0x63ab914","0x63af30c"] |
| fields.LoadRegisterFileArg2.register_file_write_row_count[1].string_address | 0x1587f6e |
| fields.LoadRegisterFileArg2.register_file_write_row_count[1].lea_candidates | ["0x63da6e4"] |
| fields.LoadRegisterFileArg2.register_file_write_mac_rows[0].string_address | 0x1584fa9 |
| fields.LoadRegisterFileArg2.register_file_write_mac_rows[0].lea_candidates | ["0x63ab939","0x63af331"] |
| fields.LoadRegisterFileArg2.register_file_write_mac_rows[1].string_address | 0x1587fbe |
| fields.LoadRegisterFileArg2.register_file_write_mac_rows[1].lea_candidates | ["0x63da709"] |
| fields.LoadRegisterFileArg2.register_file_write_flits_per_period[0].string_address | 0x1584ff8 |
| fields.LoadRegisterFileArg2.register_file_write_flits_per_period[0].lea_candidates | ["0x63ab95e","0x63af356"] |
| fields.LoadRegisterFileArg2.register_file_write_flits_per_period[1].string_address | 0x158800d |
| fields.LoadRegisterFileArg2.register_file_write_flits_per_period[1].lea_candidates | ["0x63da72e"] |
| fields.LoadRegisterFileArg2.register_file_write_valid_flits_per_period[0].string_address | 0x158504f |
| fields.LoadRegisterFileArg2.register_file_write_valid_flits_per_period[0].lea_candidates | ["0x63ab983","0x63af37b"] |
| fields.LoadRegisterFileArg2.register_file_write_valid_flits_per_period[1].string_address | 0x1588064 |
| fields.LoadRegisterFileArg2.register_file_write_valid_flits_per_period[1].lea_candidates | ["0x63da753"] |
| relocations.0x6f959e0 | 0x195b550 |
| relocations.0x6f95a00 | 0x195b5b0 |
| relocations.0x6f95a20 | 0x1bf66b0 |
| relocations.0x71e2318 | 0x6c79f50 |
| relocations.0x71e53f0 | 0x6c79800 |
| relocations.0x7232940 | 0x1924350 |
| relocations.0x72333f8 | 0x1d4eed0 |
| relocations.0x7233448 | 0x1d50540 |
| relocations.0x7233458 | 0x1d65740 |
| relocations.0x7233850 | 0x1f99040 |
| relocations.0x7241ea8 | 0x6c75040 |
| relocations.0x7241f20 | 0x6c79c50 |
| relocations.0x7242198 | 0x6c7ef60 |
| relocations.0x7242288 | 0x6c88c00 |
| relocations.0x72422e8 | 0x6c8c660 |
| relocations.0x72422f0 | 0x6c89270 |
| relocations.0x7242300 | 0x6c891f0 |
| relocations.0x7242360 | 0x6c8d480 |
| relocations.0x72424a0 | 0x6c9ed40 |
| relocations.0x72424c0 | 0x6c9f370 |
| relocations.0x72424c8 | 0x6c9f400 |
| relocations.0x72424d0 | 0x6c9f4a0 |
| vector_mode_dispatch[0].internal_tag | 0 |
| vector_mode_dispatch[0].target | 0x6c8c674 |
| vector_mode_dispatch[1].internal_tag | 1 |
| vector_mode_dispatch[1].target | 0x6c8c674 |
| vector_mode_dispatch[2].internal_tag | 2 |
| vector_mode_dispatch[2].target | 0x6c8c674 |
| vector_mode_dispatch[3].internal_tag | 3 |
| vector_mode_dispatch[3].target | 0x6c8c674 |
| vector_mode_dispatch[4].internal_tag | 4 |
| vector_mode_dispatch[4].target | 0x6c8c679 |
| vector_mode_dispatch[5].internal_tag | 5 |
| vector_mode_dispatch[5].target | 0x6c8c679 |
| vector_mode_dispatch[6].internal_tag | 6 |
| vector_mode_dispatch[6].target | 0x6c8c679 |
| vector_mode_dispatch[7].internal_tag | 7 |
| vector_mode_dispatch[7].target | 0x6c8c679 |
| vector_mode_dispatch[8].internal_tag | 8 |
| vector_mode_dispatch[8].target | 0x6c8c674 |
| vector_mode_dispatch[9].internal_tag | 9 |
| vector_mode_dispatch[9].target | 0x6c8c674 |
| vector_mode_dispatch[10].internal_tag | 10 |
| vector_mode_dispatch[10].target | 0x6c8c674 |
| vector_mode_dispatch[11].internal_tag | 11 |
| vector_mode_dispatch[11].target | 0x6c8c674 |
| vector_mode_dispatch[12].internal_tag | 12 |
| vector_mode_dispatch[12].target | 0x6c8c674 |
| vector_mode_dispatch[13].internal_tag | 13 |
| vector_mode_dispatch[13].target | 0x6c8c674 |
| vector_mode_dispatch[14].internal_tag | 14 |
| vector_mode_dispatch[14].target | 0x6c8c682 |
| vector_mode_dispatch[15].internal_tag | 15 |
| vector_mode_dispatch[15].target | 0x6c8c674 |
| vector_mode_dispatch[16].internal_tag | 16 |
| vector_mode_dispatch[16].target | 0x6c8c674 |
| vector_mode_dispatch[17].internal_tag | 17 |
| vector_mode_dispatch[17].target | 0x6c8c674 |
| vector_mode_dispatch[18].internal_tag | 18 |
| vector_mode_dispatch[18].target | 0x6c8c674 |
| vector_mode_dispatch[19].internal_tag | 19 |
| vector_mode_dispatch[19].target | 0x6c8c674 |
| vector_mode_dispatch[20].internal_tag | 20 |
| vector_mode_dispatch[20].target | 0x6c8c674 |
| vector_mode_dispatch[21].internal_tag | 21 |
| vector_mode_dispatch[21].target | 0x6c8c679 |
| vector_mode_conversion_table | [0,1,2,4,5,6,7,8,9,10] |
| fixed_point_cluster_sources[0].field | add_source |
| fixed_point_cluster_sources[0].low_bit | 0 |
| fixed_point_cluster_sources[0].width | 3 |
| fixed_point_cluster_sources[0].jump_table | 0x15a8310 |
| fixed_point_cluster_sources[0].decoded_internal_tags | [0,1,2,3,4,5] |
| fixed_point_cluster_sources[1].field | lshift_source |
| fixed_point_cluster_sources[1].low_bit | 4 |
| fixed_point_cluster_sources[1].width | 3 |
| fixed_point_cluster_sources[1].jump_table | 0x15a8328 |
| fixed_point_cluster_sources[1].decoded_internal_tags | [0,1,2,3,4,5] |
| fixed_point_cluster_sources[2].field | mul_source |
| fixed_point_cluster_sources[2].low_bit | 8 |
| fixed_point_cluster_sources[2].width | 3 |
| fixed_point_cluster_sources[2].jump_table | 0x15a8340 |
| fixed_point_cluster_sources[2].decoded_internal_tags | [0,1,2,3,4,5] |
| fixed_point_cluster_sources[3].field | rshift_source |
| fixed_point_cluster_sources[3].low_bit | 12 |
| fixed_point_cluster_sources[3].width | 3 |
| fixed_point_cluster_sources[3].jump_table | 0x15a8358 |
| fixed_point_cluster_sources[3].decoded_internal_tags | [0,1,2,3,4,5] |
| fixed_point_cluster_sources[4].field | cluster_io_source |
| fixed_point_cluster_sources[4].low_bit | 16 |
| fixed_point_cluster_sources[4].width | 3 |
| fixed_point_cluster_sources[4].jump_table | 0x15a8370 |
| fixed_point_cluster_sources[4].decoded_internal_tags | [0,1,2,3,4,5] |
| vector_arithmetic_unit_object_fields[0].name | fxp_destination |
| vector_arithmetic_unit_object_fields[0].object_offset | 0xa0 |
| vector_arithmetic_unit_object_fields[0].address_calculation | 0x6ca4d71 |
| vector_arithmetic_unit_object_fields[1].name | fxp_add |
| vector_arithmetic_unit_object_fields[1].object_offset | 0xa8 |
| vector_arithmetic_unit_object_fields[1].address_calculation | 0x6ca4d7d |
| vector_arithmetic_unit_object_fields[2].name | fxp_lshift |
| vector_arithmetic_unit_object_fields[2].object_offset | 0xc0 |
| vector_arithmetic_unit_object_fields[2].address_calculation | 0x6ca4d89 |
| vector_arithmetic_unit_object_fields[3].name | fxp_mul |
| vector_arithmetic_unit_object_fields[3].object_offset | 0xd8 |
| vector_arithmetic_unit_object_fields[3].address_calculation | 0x6ca4d95 |
| vector_arithmetic_unit_object_fields[4].name | fxp_rshift |
| vector_arithmetic_unit_object_fields[4].object_offset | 0xf0 |
| vector_arithmetic_unit_object_fields[4].address_calculation | 0x6ca4da1 |
| vector_arithmetic_unit_slot_dispatch[0].internal_tag | 1 |
| vector_arithmetic_unit_slot_dispatch[0].branch | 0x6c7505f |
| vector_arithmetic_unit_slot_dispatch[0].object_offset | 0x28 |
| vector_arithmetic_unit_slot_dispatch[1].internal_tag | 2 |
| vector_arithmetic_unit_slot_dispatch[1].branch | 0x6c75106 |
| vector_arithmetic_unit_slot_dispatch[1].object_offset | 0x40 |
| vector_arithmetic_unit_slot_dispatch[2].internal_tag | 3 |
| vector_arithmetic_unit_slot_dispatch[2].branch | 0x6c750a7 |
| vector_arithmetic_unit_slot_dispatch[2].object_offset | 0x58 |
| vector_arithmetic_unit_slot_dispatch[3].internal_tag | 4 |
| vector_arithmetic_unit_slot_dispatch[3].branch | 0x6c750bb |
| vector_arithmetic_unit_slot_dispatch[3].object_offset | 0x70 |
| vector_arithmetic_unit_slot_dispatch[4].internal_tag | 5 |
| vector_arithmetic_unit_slot_dispatch[4].branch | 0x6c750ec |
| vector_arithmetic_unit_slot_dispatch[4].object_offset | 0x88 |
| vector_arithmetic_unit_slot_dispatch[5].internal_tag | 6 |
| vector_arithmetic_unit_slot_dispatch[5].branch | 0x6c750d2 |
| vector_arithmetic_unit_slot_dispatch[5].object_offset | 0xa8 |
| vector_arithmetic_unit_slot_dispatch[6].internal_tag | 7 |
| vector_arithmetic_unit_slot_dispatch[6].branch | 0x6c7511a |
| vector_arithmetic_unit_slot_dispatch[6].object_offset | 0xc0 |
| vector_arithmetic_unit_slot_dispatch[7].internal_tag | 8 |
| vector_arithmetic_unit_slot_dispatch[7].branch | 0x6c7508d |
| vector_arithmetic_unit_slot_dispatch[7].object_offset | 0xd8 |
| vector_arithmetic_unit_slot_dispatch[8].internal_tag | 9 |
| vector_arithmetic_unit_slot_dispatch[8].branch | 0x6c7514e |
| vector_arithmetic_unit_slot_dispatch[8].object_offset | 0xf0 |
| vector_arithmetic_unit_slot_dispatch[9].internal_tag | 10 |
| vector_arithmetic_unit_slot_dispatch[9].branch | 0x6c75182 |
| vector_arithmetic_unit_slot_dispatch[9].object_offset | 미정 |
| vector_arithmetic_unit_slot_dispatch[10].internal_tag | 11 |
| vector_arithmetic_unit_slot_dispatch[10].branch | 0x6c75182 |
| vector_arithmetic_unit_slot_dispatch[10].object_offset | 미정 |
| vector_arithmetic_unit_slot_dispatch[11].internal_tag | 12 |
| vector_arithmetic_unit_slot_dispatch[11].branch | 0x6c75182 |
| vector_arithmetic_unit_slot_dispatch[11].object_offset | 미정 |
| vector_arithmetic_unit_slot_dispatch[12].internal_tag | 13 |
| vector_arithmetic_unit_slot_dispatch[12].branch | 0x6c75182 |
| vector_arithmetic_unit_slot_dispatch[12].object_offset | 미정 |
| vector_arithmetic_unit_slot_dispatch[13].internal_tag | 14 |
| vector_arithmetic_unit_slot_dispatch[13].branch | 0x6c75182 |
| vector_arithmetic_unit_slot_dispatch[13].object_offset | 미정 |
| vector_arithmetic_unit_slot_dispatch[14].internal_tag | 15 |
| vector_arithmetic_unit_slot_dispatch[14].branch | 0x6c75182 |
| vector_arithmetic_unit_slot_dispatch[14].object_offset | 미정 |
| vector_arithmetic_unit_slot_dispatch[15].internal_tag | 16 |
| vector_arithmetic_unit_slot_dispatch[15].branch | 0x6c75134 |
| vector_arithmetic_unit_slot_dispatch[15].object_offset | 0x1d0 |
| vector_arithmetic_unit_slot_dispatch[16].internal_tag | 17 |
| vector_arithmetic_unit_slot_dispatch[16].branch | 0x6c75168 |
| vector_arithmetic_unit_slot_dispatch[16].object_offset | 0x1e8 |
| vector_arithmetic_unit_slot_dispatch[17].internal_tag | 18 |
| vector_arithmetic_unit_slot_dispatch[17].branch | 0x6c75073 |
| vector_arithmetic_unit_slot_dispatch[17].object_offset | 0x200 |
| fixed_point_unit_mode_links[0].unit_tag | 6 |
| fixed_point_unit_mode_links[0].mode_tag | 9 |
| fixed_point_unit_mode_links[0].mode_assignment | 0x1d670bb |
| fixed_point_unit_mode_links[1].unit_tag | 7 |
| fixed_point_unit_mode_links[1].mode_tag | 10 |
| fixed_point_unit_mode_links[1].mode_assignment | 0x1d670d1 |
| fixed_point_unit_mode_links[2].unit_tag | 8 |
| fixed_point_unit_mode_links[2].mode_tag | 11 |
| fixed_point_unit_mode_links[2].mode_assignment | 0x1d670e8 |
| fixed_point_unit_mode_links[3].unit_tag | 9 |
| fixed_point_unit_mode_links[3].mode_tag | 12 |
| fixed_point_unit_mode_links[3].mode_assignment | 0x1d67111 |
| lowered_fixed_point_record_dispatch[0].record_tag | 0 |
| lowered_fixed_point_record_dispatch[0].target | 0x1d670a3 |
| lowered_fixed_point_record_dispatch[1].record_tag | 1 |
| lowered_fixed_point_record_dispatch[1].target | 0x1d670bf |
| lowered_fixed_point_record_dispatch[2].record_tag | 2 |
| lowered_fixed_point_record_dispatch[2].target | 0x1d670d5 |
| lowered_fixed_point_record_dispatch[3].record_tag | 3 |
| lowered_fixed_point_record_dispatch[3].target | 0x1d670ec |

