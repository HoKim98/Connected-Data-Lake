# EDF 상수의 chip별 주소

`host_shape`는 파일 내 상수의 offset·축·stride를, `dram_shape`는 chip 분할과 chip 내부 축을 지정한다.

| 값                  | 계산                                                           |
| ------------------- | -------------------------------------------------------------- |
| chip 수             | `∏ inter_chip_axes.inner[i].size`                              |
| chip 좌표 `c_i`     | `(chip / ∏ size[i+1..]) % size[i]`                             |
| host base           | `host_shape.offset + Σ c_i × host_axis[i].stride`              |
| chip 축의 host 크기 | 같은 tag의 `inter_chip_axes` 크기와 같고, fragment 축 크기는 1 |
| destination         | `intra_chip_axes.offset`와 내부 축의 `size`, `stride`          |
| device extent       | `offset + 1 + Σ (size_i − 1) × stride_i`                       |

Destination 축 크기 0은 device extent 0을 만든다. 계산에는 checked integer 산술을 사용하고, chip 수는 EDF의 chip 수와 일치한다. 반환 `CopyFragment.source`는 host base와 축 배열을, `destination`은 chip 내부 offset과 축 배열을 담는다.

Host 축 `[chip:4, inner:N]`, stride `[N,1]`의 chip `c`는 host byte `[cN,(c+1)N)`을 소비한다. Device 축 `[inner:N]`, stride 1의 device extent는 `N`이다. `ResidentProgram::load`는 fragment를 byte 구간으로 펼쳐 파일 범위를 장치에 올린다.

```sh
rg -n 'struct ConstantArena|fn chip_copy|chip_copy\(|upload_file' contrib/polytime-machine-npu/src/runtime
```

컨테이너 구조는 [FXB_FORMAT.md](FXB_FORMAT.md), byte 전개는 [RESIDENT_TRANSFERS.md](RESIDENT_TRANSFERS.md)를 따른다.
