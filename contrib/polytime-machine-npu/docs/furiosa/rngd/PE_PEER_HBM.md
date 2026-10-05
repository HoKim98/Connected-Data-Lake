# PE 발행 HBM peer 전송

`guest/src/kmod/peer.rs::lease_transfer`는 PE opcode `0x80`의 `{source:u64,destination:u64,size:u64}`를 해석한다. `destination`의 상위 비트는 peer BAR4 항목을, 하위 32bit는 항목 offset을 지정한다. PLDA 목적지 주소는 `group.entries[entry]+(destination&0xffffffff)`이다.

PE-view source는 ATU base가 0이면 source word이고, PE별 ATU base가 설정되면 `source−(PE_BASE+512MiB)+atu_base`다. `lease_transfer`는 `PE_BASE..PE_BASE+HBM_SPAN`(48 GiB − 512 MiB) 범위의 source와 byte 길이를 받고, PLDA source로 PE-view 주소 + `HBM_OFFSET`(256 MiB, `0x10000000`)을 쓴다. vendor `pe_pdma.c:77`은 PE-view 주소를 `npu_pdma_submit`에 넘기고, 그 함수는 `NPU_DRAM_BASE + src`(`npu_pdma_remote.c:145`, `NPU_DRAM_BASE` = 256 MiB)를 PLDA에 기록한다. H2D·D2H의 `PF_HBM_OFFSET`과 같은 BAR4 offset이다. `peer.rs::program_atu`는 base와 extent를 PE별로 기록한다.

Opcode `0x80`은 `peer_pdma.rs::PendingPeerDma`를 생성하고 `{id,source,destination,length,mapping,channel,submitted,result}`를 보유한다. `peer::lease_transfer`는 IOVA·inflight 참조를, `admin::try_bridge`는 bridge·PLDA channel lease를 공급한다. `transfer::start_peer_linear`는 CONTROL `0x000023a1`을 쓰고, `poll_peer_linear`는 HOST END/ERROR를 읽고 END가 선 channel만 STATUS를 읽으며, `finish_peer_linear`는 STOP·START0·HOST W1C를 쓴다. `pe.rs::advance_peer_dma`는 signed 결과를 같은 ID의 opcode `0x80` SQ reply 한 word에 넣고, reply는 cache된 SQ head가 빈 entry 둘을 보이면 그 head로 쓰고, 그 밖의 경우에 head register를 읽는다. 이 reply는 host user buffer를 통과하는 opcode 0/1과 별도의 PE 발행 요청이다. PE CQ record 형식과 Linux 요청 소유권은 [PE CQ 소유권](PE_CQE_OWNERSHIP.md)에 있다.

```sh
rg -n 'HBM_OFFSET|fn program_atu|fn lease_transfer|PendingPeerDma|fn advance_peer_dma|fn start_peer_linear' examples/furiosa-npu-driver-rngd/guest/src/kmod/{peer,peer_pdma,transfer,admin,pe}.rs
```
