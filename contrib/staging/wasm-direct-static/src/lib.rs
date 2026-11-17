//! The files of a static directory, such as an image volume, served over
//! wasm-direct-http on wasm-direct-core eDMA.
#![no_std]

extern crate alloc;

// 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈 SCRATCH
// 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image volume 형태로
// 마운트해 서빙해야 한다. 코드에선 이들 파일에 대한 하드코딩을 금지한다."
pub mod directory;
pub mod media_type;
