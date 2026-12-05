"""Optional PyTorch GRU trained without reading held-out test traces."""

import copy
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path

try:
    import torch
    from torch import nn
except ImportError as exc:
    raise ImportError("Install the optional ML dependency: pip install -e '.[ml]'") from exc

from .dataset import MODEL_FEATURE_NAMES, feature_rows, load_manifest
from .detectors import Alert
from .events import FileEvent
from .features import RollingFeatureExtractor


class TemporalGRU(nn.Module):
    def __init__(self, input_size: int, hidden_size: int = 32) -> None:
        super().__init__()
        self.gru = nn.GRU(input_size, hidden_size, batch_first=True)
        self.head = nn.Linear(hidden_size, 1)

    def forward(self, windows: torch.Tensor) -> torch.Tensor:
        _, hidden = self.gru(windows)
        return self.head(hidden[-1]).squeeze(-1)


def _vectors_by_scenario(rows: list[dict], mean: torch.Tensor, scale: torch.Tensor,
                         sequence_length: int) -> tuple[torch.Tensor, torch.Tensor]:
    histories: dict[str, deque[list[float]]] = defaultdict(lambda: deque(maxlen=sequence_length))
    sequences: list[torch.Tensor] = []
    labels: list[float] = []
    width = len(MODEL_FEATURE_NAMES)
    for row in rows:
        vector = [float(row["features"][name]) for name in MODEL_FEATURE_NAMES]
        history = histories[row["scenario_id"]]
        history.append(vector)
        padded = [[0.0] * width] * (sequence_length - len(history)) + list(history)
        sequences.append((torch.tensor(padded, dtype=torch.float32) - mean) / scale)
        labels.append(float(row["label"]))
    return torch.stack(sequences), torch.tensor(labels, dtype=torch.float32)


def train_model(manifest_path: Path, checkpoint_path: Path, *, window_ms: int = 10_000,
                sequence_length: int = 8, hidden_size: int = 32, epochs: int = 30,
                batch_size: int = 64, learning_rate: float = 0.001, seed: int = 7) -> dict:
    """Fit on train, select by validation loss, and never open test traces."""
    if min(window_ms, sequence_length, hidden_size, epochs, batch_size) < 1 or learning_rate <= 0:
        raise ValueError("training dimensions and learning rate must be positive")
    scenarios = load_manifest(manifest_path)
    selected = [item for item in scenarios if item.split in {"train", "validation"}]
    if not any(item.split == "train" for item in selected):
        raise ValueError("manifest needs training scenarios")
    if not any(item.split == "validation" for item in selected):
        raise ValueError("manifest needs validation scenarios")
    rows = list(feature_rows(selected, window_ms))
    train_rows = [row for row in rows if row["split"] == "train"]
    validation_rows = [row for row in rows if row["split"] == "validation"]
    if not train_rows or not validation_rows:
        raise ValueError("training and validation scenarios must contain target-process events")
    positive = sum(row["label"] for row in train_rows)
    negative = len(train_rows) - positive
    if not positive or not negative:
        raise ValueError("training data must include attack and benign windows")
    validation_positive = sum(row["label"] for row in validation_rows)
    if not validation_positive or validation_positive == len(validation_rows):
        raise ValueError("validation data must include attack and benign windows")

    torch.manual_seed(seed)
    train_vectors = torch.tensor(
        [[float(row["features"][name]) for name in MODEL_FEATURE_NAMES] for row in train_rows],
        dtype=torch.float32,
    )
    mean = train_vectors.mean(dim=0)
    scale = train_vectors.std(dim=0, unbiased=False).clamp_min(1.0)
    x_train, y_train = _vectors_by_scenario(train_rows, mean, scale, sequence_length)
    x_val, y_val = _vectors_by_scenario(validation_rows, mean, scale, sequence_length)

    model = TemporalGRU(len(MODEL_FEATURE_NAMES), hidden_size)
    optimizer = torch.optim.Adam(model.parameters(), lr=learning_rate)
    loss_function = nn.BCEWithLogitsLoss(pos_weight=torch.tensor(negative / positive))
    dataset = torch.utils.data.TensorDataset(x_train, y_train)
    loader = torch.utils.data.DataLoader(
        dataset, batch_size=batch_size, shuffle=True,
        generator=torch.Generator().manual_seed(seed),
    )
    best_loss = float("inf")
    best_epoch = 0
    best_state = None
    patience = 5
    for epoch in range(1, epochs + 1):
        model.train()
        for x_batch, y_batch in loader:
            optimizer.zero_grad()
            loss = loss_function(model(x_batch), y_batch)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimizer.step()
        model.eval()
        with torch.no_grad():
            validation_loss = float(loss_function(model(x_val), y_val))
        if validation_loss < best_loss - 1e-5:
            best_loss = validation_loss
            best_epoch = epoch
            best_state = copy.deepcopy(model.state_dict())
        elif epoch - best_epoch >= patience:
            break
    assert best_state is not None
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    torch.save({
        "format_version": 1,
        "feature_names": list(MODEL_FEATURE_NAMES),
        "window_ms": window_ms,
        "sequence_length": sequence_length,
        "hidden_size": hidden_size,
        "mean": mean,
        "scale": scale,
        "state_dict": best_state,
        "threshold": 0.5,
    }, checkpoint_path)
    return {
        "train_windows": len(train_rows),
        "validation_windows": len(validation_rows),
        "best_epoch": best_epoch,
        "best_validation_loss": best_loss,
        "checkpoint": str(checkpoint_path),
        "test_traces_opened": 0,
    }


@dataclass(slots=True)
class LoadedModel:
    model: TemporalGRU
    mean: torch.Tensor
    scale: torch.Tensor
    window_ms: int
    sequence_length: int
    threshold: float


def load_model(path: Path) -> LoadedModel:
    payload = torch.load(path, map_location="cpu", weights_only=True)
    if payload.get("format_version") != 1 or payload.get("feature_names") != list(MODEL_FEATURE_NAMES):
        raise ValueError("checkpoint feature schema does not match this code")
    model = TemporalGRU(len(MODEL_FEATURE_NAMES), payload["hidden_size"])
    model.load_state_dict(payload["state_dict"])
    model.eval()
    return LoadedModel(model, payload["mean"], payload["scale"], payload["window_ms"],
                       payload["sequence_length"], payload["threshold"])


class GRUDetector:
    """Use the saved model as an alert-only per-process detector."""

    def __init__(self, loaded: LoadedModel) -> None:
        self.loaded = loaded
        self.extractor = RollingFeatureExtractor(loaded.window_ms)
        self.histories: dict[int, deque[list[float]]] = defaultdict(
            lambda: deque(maxlen=loaded.sequence_length)
        )
        self.alerted: set[int] = set()

    def observe(self, event: FileEvent) -> Alert | None:
        if event.process_id == 0 or event.process_id in self.alerted:
            return None
        window = self.extractor.observe(event).as_dict()
        history = self.histories[event.process_id]
        history.append([float(window[name]) for name in MODEL_FEATURE_NAMES])
        padded = [[0.0] * len(MODEL_FEATURE_NAMES)] * (
            self.loaded.sequence_length - len(history)
        ) + list(history)
        sequence = (torch.tensor(padded, dtype=torch.float32) - self.loaded.mean) / self.loaded.scale
        with torch.no_grad():
            score = float(torch.sigmoid(self.loaded.model(sequence.unsqueeze(0))).item())
        if score < self.loaded.threshold:
            return None
        self.alerted.add(event.process_id)
        return Alert(event.time_ms, event.process_id, f"GRU score {score:.3f}")
