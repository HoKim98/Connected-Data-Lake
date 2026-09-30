# MemTotal 산식과 같은 boot의 드라이버 교체

2026-09-28. 현재 팀의 GPT 비교 값과 Linux7 원형 source를 연결한다.
원형 MemTotal=107107140KiB, R7=107107116KiB이며 차이는24KiB다.
PAGE_SIZE4096에서 이 차이는 관리 RAM page6개다.
팀이 읽은 QEMU 인자·104GiB·CPU64·kernel·카드·command line은 같은 값이다.

`fs/proc/meminfo.c:26…29,41,56`은 si_meminfo의 totalram을 page→KiB로 출력한다.
`mm/show_mem.c:69…77`은 totalram_pages()를 totalram에 넣는다.
따라서 `MemTotal_KiB=totalram_pages()×PAGE_SIZE/1024`다.
MemFree는 같은 구조의 freeram을 출력하며 실행 중 할당량을 별도 필드로 유지한다.
산식 원형은 [meminfo.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/fs/proc/meminfo.c), [show_mem.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/mm/show_mem.c)다.

`mm/memblock.c:2151…2170,2197…2206`은 boot의 free memory range를 buddy allocator와 totalram에 게시한다.
`mm/page_alloc.c:5813…5818,5854…5860`은 관리 page 수 조정과 reserved page 반환에서 totalram을 갱신한다.
일반 allocator는 기존 관리 page를 할당·반환하고 이 MemTotal 산식을 유지한다.
source는 [memblock.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/mm/memblock.c), [page_alloc.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/mm/page_alloc.c)다.

`arch/x86/boot/compressed/kaslr.c:808…851`은 각 boot의 커널 물리·가상 위치를 선택한다.
`arch/x86/mm/init.c:116…154`은 early page table을 memblock/brk에서 확보한다.
같은 파일의157…172는 KASLR memory 배치와 PUD 정렬에 따른 page table 수 관계를 기록한다.
이 source들은 boot별24KiB 차이의 예약 배치 후보를 구체화한다. 실제6page 소유자는 boot memory range와 예약 표로 연결한다.
원형 주소는 [kaslr.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/arch/x86/boot/compressed/kaslr.c), [x86 init.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/arch/x86/mm/init.c)다.

```sh
getconf PAGESIZE
cat /proc/sys/kernel/random/boot_id
sed -n '1,3p' /proc/meminfo
cat /proc/cmdline
```
