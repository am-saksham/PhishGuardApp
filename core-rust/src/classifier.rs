use crate::features::NUM_FEATURES;
use ort::environment::Environment;
use ort::session::{builder::GraphOptimizationLevel, Session};
use ort::value::Tensor;
use serde::Deserialize;
use std::sync::{LazyLock, Mutex};
use thiserror::Error;

static ORT_ENV: LazyLock<Environment> = LazyLock::new(|| {
    ort::init()
        .with_name("phishguard")
        .build()
        .expect("ONNX Runtime environment initialization must succeed")
});

#[derive(Debug, Error)]
pub enum ClassifierError {
    #[error("ONNX session error: {0}")]
    Ort(String),
    #[error("invalid model config: {0}")]
    Config(String),
    #[error("unexpected ONNX output shape")]
    UnexpectedOutput,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModelConfig {
    pub threshold: f32,
    pub num_features: usize,
    pub model_sha256: String,
}

pub struct LexicalClassifier {
    session: Mutex<Session>,
    threshold: f32,
}

impl LexicalClassifier {
    pub fn from_bytes(model_bytes: &[u8], config_json: &str) -> Result<Self, ClassifierError> {
        let cfg: ModelConfig = serde_json::from_str(config_json)
            .map_err(|e| ClassifierError::Config(e.to_string()))?;
        if cfg.num_features != NUM_FEATURES {
            return Err(ClassifierError::Config(format!(
                "expected {} features, config has {}",
                NUM_FEATURES, cfg.num_features
            )));
        }

        let session = Session::builder(&ORT_ENV)
            .map_err(|e| ClassifierError::Ort(e.to_string()))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| ClassifierError::Ort(e.to_string()))?
            .with_intra_threads(1)
            .map_err(|e| ClassifierError::Ort(e.to_string()))?
            .commit_from_memory(model_bytes)
            .map_err(|e| ClassifierError::Ort(e.to_string()))?;

        Ok(Self {
            session: Mutex::new(session),
            threshold: cfg.threshold,
        })
    }

    #[inline]
    pub fn threshold(&self) -> f32 {
        self.threshold
    }

    pub fn predict_proba(&self, features: &[f32; NUM_FEATURES]) -> Result<f32, ClassifierError> {
        let input_tensor = Tensor::from_array(([1usize, NUM_FEATURES], features.to_vec()))
            .map_err(|e| ClassifierError::Ort(e.to_string()))?;

        let mut guard = self
            .session
            .lock()
            .map_err(|_| ClassifierError::Ort("classifier mutex poisoned".to_string()))?;

        let outputs = guard
            .run(ort::inputs!["float_input" => input_tensor])
            .map_err(|e| ClassifierError::Ort(e.to_string()))?;

        // LightGBM ONNX with zipmap=False outputs: [0] = labels [N], [1] = probabilities [N, 2]
        let fallback = outputs.iter().nth(1).map(|(_, v)| v);
        let prob_val = outputs
            .get("probabilities")
            .or(fallback.as_deref())
            .ok_or(ClassifierError::UnexpectedOutput)?;

        let (_shape, slice) = prob_val
            .try_extract_tensor::<f32>()
            .map_err(|e| ClassifierError::Ort(e.to_string()))?;

        if slice.len() < 2 {
            return Err(ClassifierError::UnexpectedOutput);
        }
        Ok(slice[1])
    }
}
