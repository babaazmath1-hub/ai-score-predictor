import pandas as pd
from sklearn.linear_model import LinearRegression

def train_model():
    data = {
        'study_hours': [1,2,3,4,5,6,7,8],
        'sleep_hours': [8,7,6,6,5,5,4,4],
        'score': [35,40,50,55,65,70,80,90]
    }

    df = pd.DataFrame(data)

    X = df[['study_hours','sleep_hours']]
    y = df['score']

    model = LinearRegression()
    model.fit(X, y)

    return model