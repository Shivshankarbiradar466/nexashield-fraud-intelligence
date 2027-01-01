"""Optional Flower NumPyClient.
Only model parameters and sample counts are transmitted; institution records stay local."""
import numpy as np
import flwr as fl
from sklearn.linear_model import SGDClassifier

class LocalInstitutionClient(fl.client.NumPyClient):
    def __init__(self,X,y):
        self.X=np.asarray(X,dtype=float)
        self.y=np.asarray(y,dtype=int)
        # Fixed domain scaling keeps coefficient spaces comparable across institutions.
        scales=np.array([10000.0,23.0,1.0,1.0,100.0,100.0,120.0])
        self.X=self.X/scales
        self.model=SGDClassifier(loss="log_loss",random_state=42)
        self.model.partial_fit(self.X,self.y,classes=np.array([0,1]))
    def get_parameters(self,config):
        return [self.model.coef_.astype(float),self.model.intercept_.astype(float)]
    def fit(self,parameters,config):
        self.model.coef_=np.asarray(parameters[0]); self.model.intercept_=np.asarray(parameters[1])
        self.model.classes_=np.array([0,1])
        self.model.partial_fit(self.X,self.y)
        return self.get_parameters(config),len(self.y),{"local_rows":len(self.y)}
    def evaluate(self,parameters,config):
        self.model.coef_=np.asarray(parameters[0]); self.model.intercept_=np.asarray(parameters[1])
        self.model.classes_=np.array([0,1])
        from sklearn.metrics import log_loss
        probs=self.model.predict_proba(self.X)
        return float(log_loss(self.y,probs,labels=[0,1])),len(self.y),{"local_accuracy":float(self.model.score(self.X,self.y))}
