import os
import copy
import torch
import torch.nn as nn
import numpy as np
from sklearn.metrics import average_precision_score


class FocalLoss(nn.Module):
    """Binary focal loss on logits with optional positive-class weighting."""

    def __init__(self, alpha: float = 0.75, gamma: float = 2.0):
        super().__init__()
        self.alpha = alpha
        self.gamma = gamma

    def forward(self, logits: torch.Tensor, targets: torch.Tensor) -> torch.Tensor:
        base = nn.functional.binary_cross_entropy_with_logits(
            logits, targets, reduction="none"
        )
        probability = torch.sigmoid(logits)
        p_t = probability * targets + (1.0 - probability) * (1.0 - targets)
        alpha_t = self.alpha * targets + (1.0 - self.alpha) * (1.0 - targets)
        return (alpha_t * (1.0 - p_t).pow(self.gamma) * base).mean()

class GRUSequenceModel(nn.Module):
    def __init__(
        self,
        input_dim: int = 10,
        hidden_dim: int = 16,
        num_layers: int = 1,
        output_dim: int = 1,
        dropout: float = 0.0,
    ):
        super(GRUSequenceModel, self).__init__()
        self.hidden_dim = hidden_dim
        self.num_layers = num_layers
        
        self.gru = nn.GRU(
            input_size=input_dim,
            hidden_size=hidden_dim,
            num_layers=num_layers,
            batch_first=True,
            dropout=dropout if num_layers > 1 else 0.0,
        )
        self.head = nn.Sequential(nn.Dropout(dropout), nn.Linear(hidden_dim, output_dim))
        
    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """
        x: tensor of shape (batch_size, seq_len, input_dim)
        Returns:
            out: tensor of shape (batch_size, output_dim)
        """
        # Initialize hidden state with zeros
        h0 = torch.zeros(self.num_layers, x.size(0), self.hidden_dim).to(x.device)
        
        # Forward propagate GRU
        out, _ = self.gru(x, h0)
        
        # Decode the hidden state of the last time step
        out = self.head(out[:, -1, :])
        return out

class GRUDetector:
    def __init__(
        self,
        input_dim: int = 10,
        hidden_dim: int = 16,
        num_layers: int = 1,
        dropout: float = 0.0,
        device: str = "cpu",
    ):
        self.device = torch.device(device)
        self.model = GRUSequenceModel(
            input_dim, hidden_dim, num_layers, 1, dropout
        ).to(self.device)
        self.input_dim = input_dim
        self.hidden_dim = hidden_dim
        self.num_layers = num_layers
        self.dropout = dropout
        self.training_history = []
        
    def fit(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: np.ndarray,
        y_val: np.ndarray,
        epochs: int = 3,
        batch_size: int = 64,
        lr: float = 0.001,
        weight_decay: float = 1e-5,
        loss_type: str = "weighted_bce",
        balanced_sampling: bool = False,
        patience: int = 4,
        seed: int = 42,
    ):
        """Train with imbalance controls, scheduling, and validation early stopping."""
        torch.manual_seed(seed)
        np.random.seed(seed)
        # Calculate class weights for imbalance
        neg_count = np.sum(y_train == 0.0)
        pos_count = np.sum(y_train == 1.0)
        pos_weight = float(neg_count) / max(1.0, float(pos_count))

        if loss_type == "focal":
            criterion = FocalLoss(alpha=0.75, gamma=2.0)
        elif loss_type == "bce":
            criterion = nn.BCEWithLogitsLoss()
        elif loss_type == "weighted_bce":
            criterion = nn.BCEWithLogitsLoss(
                pos_weight=torch.tensor([pos_weight]).to(self.device)
            )
        else:
            raise ValueError(f"Unsupported loss_type: {loss_type}")
        optimizer = torch.optim.Adam(self.model.parameters(), lr=lr, weight_decay=weight_decay)
        scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(
            optimizer, mode="max", factor=0.5, patience=1
        )
        
        X_train_t = torch.tensor(X_train, dtype=torch.float32).to(self.device)
        y_train_t = torch.tensor(y_train, dtype=torch.float32).unsqueeze(1).to(self.device)
        X_val_t = torch.tensor(X_val, dtype=torch.float32).to(self.device)
        y_val_t = torch.tensor(y_val, dtype=torch.float32).unsqueeze(1).to(self.device)
        
        # Prepare datasets
        dataset = torch.utils.data.TensorDataset(X_train_t, y_train_t)
        sampler = None
        if balanced_sampling:
            class_counts = np.bincount(y_train.astype(int), minlength=2)
            sample_weights = np.array(
                [1.0 / max(1, class_counts[int(label)]) for label in y_train],
                dtype=np.float64,
            )
            sampler = torch.utils.data.WeightedRandomSampler(
                torch.as_tensor(sample_weights, dtype=torch.double),
                num_samples=len(sample_weights),
                replacement=True,
            )
        loader = torch.utils.data.DataLoader(
            dataset,
            batch_size=batch_size,
            shuffle=sampler is None,
            sampler=sampler,
        )

        best_ap = -1.0
        best_state = copy.deepcopy(self.model.state_dict())
        stale_epochs = 0
        self.training_history = []
        for epoch in range(epochs):
            self.model.train()
            epoch_loss = 0.0
            for batch_X, batch_y in loader:
                optimizer.zero_grad()
                outputs = self.model(batch_X)
                loss = criterion(outputs, batch_y)
                loss.backward()
                optimizer.step()
                epoch_loss += loss.item() * batch_X.size(0)
            
            train_loss = epoch_loss / len(X_train)
            self.model.eval()
            with torch.no_grad():
                val_logits = self.model(X_val_t)
                val_loss = float(criterion(val_logits, y_val_t).item())
                val_probability = torch.sigmoid(val_logits).cpu().numpy().ravel()
            validation_ap = float(average_precision_score(y_val, val_probability))
            scheduler.step(validation_ap)
            learning_rate = float(optimizer.param_groups[0]["lr"])
            self.training_history.append(
                {
                    "epoch": epoch + 1,
                    "train_loss": float(train_loss),
                    "validation_loss": val_loss,
                    "validation_pr_auc": validation_ap,
                    "learning_rate": learning_rate,
                }
            )
            print(
                f"GRU Epoch {epoch+1}/{epochs} "
                f"Train Loss: {train_loss:.4f} Validation Loss: {val_loss:.4f} "
                f"Validation PR-AUC: {validation_ap:.4f}"
            )
            if validation_ap > best_ap + 1e-5:
                best_ap = validation_ap
                best_state = copy.deepcopy(self.model.state_dict())
                stale_epochs = 0
            else:
                stale_epochs += 1
                if stale_epochs >= patience:
                    break
        self.model.load_state_dict(best_state)
            
    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Predicts probability of sequence anomaly."""
        self.model.eval()
        X_t = torch.tensor(X, dtype=torch.float32).to(self.device)
        with torch.no_grad():
            outputs = torch.sigmoid(self.model(X_t))
        return outputs.cpu().numpy().flatten()
        
    def save(self, path: str):
        """Saves model weights to path."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        torch.save(
            {
                "state_dict": self.model.state_dict(),
                "input_dim": self.input_dim,
                "hidden_dim": self.hidden_dim,
                "num_layers": self.num_layers,
                "dropout": self.dropout,
                "training_history": self.training_history,
            },
            path,
        )
        
    def load(self, path: str):
        """Loads model weights from path."""
        artifact = torch.load(path, map_location=self.device)
        if isinstance(artifact, dict) and "state_dict" in artifact:
            architecture = (
                int(artifact.get("input_dim", self.input_dim)),
                int(artifact.get("hidden_dim", self.hidden_dim)),
                int(artifact.get("num_layers", self.num_layers)),
                float(artifact.get("dropout", self.dropout)),
            )
            current = (self.input_dim, self.hidden_dim, self.num_layers, self.dropout)
            if architecture != current:
                self.input_dim, self.hidden_dim, self.num_layers, self.dropout = architecture
                self.model = GRUSequenceModel(
                    self.input_dim,
                    self.hidden_dim,
                    self.num_layers,
                    1,
                    self.dropout,
                ).to(self.device)
            self.model.load_state_dict(artifact["state_dict"])
            self.training_history = artifact.get("training_history", [])
        else:
            self.model.load_state_dict(artifact)
        self.model.eval()
