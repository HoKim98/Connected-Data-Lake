# GPT 모델 객체의 라이선스와 배포 단위

공급 디렉터리 `/mnt/build/models/furiosa-ai/gpt-oss-120b`는 `README.md`, `LICENSE`, `USAGE_POLICY`, checkpoint shard, FXB 두 개를 담는다. README front matter는 `license: apache-2.0`을 선언하고 같은 저장소의 FXB를 모델 실행 bundle로 설명한다. [모델 카드](https://huggingface.co/furiosa-ai/gpt-oss-120b)와 [LICENSE](https://huggingface.co/furiosa-ai/gpt-oss-120b/blob/main/LICENSE)는 배포 위치의 원문이다. 로컬 LICENSE는 Apache License 2.0 본문이며 USAGE_POLICY는 모델 사용 시 적용 법률 준수를 요청한다.

Apache 2.0 제1절은 Object form에 기계적으로 변환된 코드와 매체 형식을 포함한다. 제2절은 Source/Object form의 복사와 파생물 작성·배포 권한을 정한다. 제4절은 배포물의 LICENSE 동봉, 변경 파일 표시, 해당 attribution 유지, 공급 NOTICE가 있는 경우 그 내용 전달을 정한다. 배포 경로는 저장소 LICENSE·USAGE_POLICY와 적용 가능한 attribution을 FXB와 함께 보관한다.

`contrib/polytime-fxb-compiler/src/pe_object.rs`는 marked PolyASM 함수와 공급 EDF의 공개 port를 연결한다. 선택 EDF의 PE 명령어, 상수, private tensor binding, Copy node, mutable alias는 객체 byte로 보존된다. `manifest.extras.polytime_pe_object_link`는 source 함수와 EDF member의 binding을 기록한다. 이 계약과 독립 생성 PE의 구분은 [PE_OBJECT_LINK.md](PE_OBJECT_LINK.md)에 있다.

공급 legacy `gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb`는 EDF 297개, RC0 `gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`는 EDF 372개를 담는다. [GPT_OSS_120B_FXB.md](GPT_OSS_120B_FXB.md)는 ZIP member와 role·bucket·byte 구간을 정의한다. README의 FXB 서술과 로컬 LICENSE가 이 객체 선택의 repository 단위를 지정한다.
