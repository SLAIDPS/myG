from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from central.middleware.rbac import require_permission, require_role


router = APIRouter(prefix="/api/v1/ml-model", tags=["ml-model"])


@router.get("")
async def get_ml_model_info(request: Request, _user=Depends(require_permission("M1"))):
    stats = request.app.state.runtime.ml_engine.stats
    return {
        "architecture": "LSTM Autoencoder + HistGradientBoosting",
        "layers": [
            "Input(20,29)",
            "LSTM(64, return_sequences=True)",
            "BatchNormalization",
            "Dropout(0.2)",
            "LSTM(32, return_sequences=True)",
            "BatchNormalization",
            "Dropout(0.2)",
            "LSTM(32, return_sequences=False)",
            "BatchNormalization",
            "RepeatVector(20)",
            "LSTM(32, return_sequences=True)",
            "BatchNormalization",
            "LSTM(64, return_sequences=True)",
            "BatchNormalization",
            "TimeDistributed(Dense(29))"
        ],
        "stats": stats,
        "model_loaded": {
            "ae": request.app.state.runtime.ml_engine.ae_model is not None,
            "gbm": request.app.state.runtime.ml_engine.gbm_model is not None,
            "scaler": request.app.state.runtime.ml_engine.scaler is not None,
            "encoders": request.app.state.runtime.ml_engine.encoders is not None,
        },
    }


@router.get("/health")
async def get_ml_health(request: Request, _user=Depends(require_role("admin", "security_user"))):
    engine = request.app.state.runtime.ml_engine
    return engine.get_health_report()
