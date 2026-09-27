//! A bounded HTTP probe backed by one real GPT-OSS-120B projection tensor.
//!
//! `projection-fixture` selects this route in a separate guest image. It
//! reads the published safetensors index and headers, binds layer zero's
//! BF16 key projection and bias, and multiplies the supplied residual vector
//! through the same contraction used by the decoder. Its response is a
//! numeric projection, never a language-model completion.

use alloc::{vec, vec::Vec};

use serde::{Deserialize, Serialize};
#[cfg(feature = "export")]
use wasm_direct_core::export;
use wasm_direct_core::{
    error::ErrorKind,
    math::weights::{BFloat16, Weights},
    path::{Path, PathBuf},
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse};
#[cfg(feature = "export")]
use wasm_direct_http::{LazyHttpHandle, offload};

use crate::{
    checkpoint::assets::{self, Inventory},
    config,
    consts::{CONTENT_JSON, HEADER_CONTENT_TYPE, REQUEST_BYTES},
    contraction,
};

/// The mount path in the Linux VM serving the published checkpoint.
pub const CHECKPOINT_PATH: &str = "/mnt/build/models/furiosa-ai/gpt-oss-120b";
/// The published BF16 matrix used by this probe, shape `[512, 2880]`.
pub const WEIGHT: &str = "model.layers.0.self_attn.k_proj.weight";
/// The matching published BF16 bias, shape `[512]`.
pub const BIAS: &str = "model.layers.0.self_attn.k_proj.bias";
/// Number of key-projection scalars returned for one input vector.
pub const OUTPUTS: usize = config::KEY_HEADS * config::HEAD;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectionRequest {
    input: Vec<f32>,
}

#[derive(Serialize)]
struct ProjectionResponse {
    tensor: &'static str,
    output: Vec<f32>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProjectionError {
    Input,
    Checkpoint,
    Computation,
}

impl ProjectionError {
    const fn status(self) -> u16 {
        match self {
            Self::Input => 400,
            Self::Checkpoint => 503,
            Self::Computation => 500,
        }
    }

    const fn body(self) -> &'static [u8] {
        match self {
            Self::Input => b"{\"error\":\"input must contain exactly 2880 finite numbers\"}",
            Self::Checkpoint => b"{\"error\":\"published checkpoint is unavailable or invalid\"}",
            Self::Computation => b"{\"error\":\"projection computation failed\"}",
        }
    }
}

/// Binds one projection from a validated inventory and evaluates it.
/// Every published tensor byte comes from the checkpoint, and the output
/// retains the decoder's row order and BF16-to-f32 conversion.
pub async fn project_layer_zero_key(
    inventory: &Inventory,
    input: &[f32],
) -> core::result::Result<Vec<f32>, ProjectionError> {
    if input.len() != config::WIDTH
        || input.iter().any(|value| !value.is_finite())
    {
        return Err(ProjectionError::Input);
    }
    let weight = inventory
        .read_tensor(WEIGHT)
        .await
        .map_err(|_| ProjectionError::Checkpoint)?;
    let bias = inventory
        .read_bf16_f32(BIAS)
        .await
        .map_err(|_| ProjectionError::Checkpoint)?;
    let weight =
        Weights::new(&weight, BFloat16).ok_or(ProjectionError::Checkpoint)?;
    let mut output = vec![0.0_f32; OUTPUTS];
    contraction::project(&weight, input, Some(&bias), &mut output)
        .ok_or(ProjectionError::Computation)?;
    Ok(output)
}

/// Verifies the complete index and fifteen shard headers before projection.
pub async fn project_from_checkpoint(
    directory: &Path,
    input: &[f32],
) -> core::result::Result<Vec<f32>, ProjectionError> {
    if input.len() != config::WIDTH
        || input.iter().any(|value| !value.is_finite())
    {
        return Err(ProjectionError::Input);
    }
    let inventory = assets::inspect(directory)
        .await
        .map_err(|_| ProjectionError::Checkpoint)?;
    project_layer_zero_key(&inventory, input).await
}

async fn answer(
    handle: HttpHandle,
    status: u16,
    body: &[u8],
) -> Result<HttpResponse> {
    let mut response = handle.response(status).await?;
    response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
    response.body(body).await
}

/// The sole route of the fixture build. The normal image exports the chat
/// route from `crate::handle` instead.
#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/internal/gpt-oss/layer-0-key-projection/?$",
        method = "POST",
        protocol = "L7/http"
    )
)]
pub async fn handle(mut handle: HttpHandle) -> Result<HttpResponse> {
    let body = handle.body().await?;
    if body.len() > REQUEST_BYTES {
        return answer(handle, 413, b"{\"error\":\"request is too large\"}")
            .await;
    }
    let Ok(request) = serde_json::from_slice::<ProjectionRequest>(&body) else {
        return answer(handle, 400, ProjectionError::Input.body()).await;
    };
    let directory = PathBuf::try_from(CHECKPOINT_PATH)
        .map_err(|_| ErrorKind::InvalidData)?;
    let output = match project_from_checkpoint(&directory, &request.input).await
    {
        Ok(output) => output,
        Err(error) => {
            return answer(handle, error.status(), error.body()).await;
        }
    };
    let json = serde_json::to_vec(&ProjectionResponse {
        tensor: WEIGHT,
        output,
    })
    .map_err(|_| ErrorKind::InvalidData)?;
    answer(handle, 200, &json).await
}
