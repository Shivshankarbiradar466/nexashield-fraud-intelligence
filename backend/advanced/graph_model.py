"""PyTorch Geometric graph classifier architecture; train only with labelled graph data."""
import torch
from torch import nn
from torch_geometric.nn import GCNConv

class FraudRingGNN(nn.Module):
    def __init__(self,input_dim,hidden=32):
        super().__init__()
        self.conv1=GCNConv(input_dim,hidden)
        self.conv2=GCNConv(hidden,hidden)
        self.head=nn.Linear(hidden,2)
        self.dropout=nn.Dropout(0.25)
    def forward(self,x,edge_index):
        x=torch.relu(self.conv1(x,edge_index))
        x=self.dropout(x)
        x=torch.relu(self.conv2(x,edge_index))
        return self.head(x)
