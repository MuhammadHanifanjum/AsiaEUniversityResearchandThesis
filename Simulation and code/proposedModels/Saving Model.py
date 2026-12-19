import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from mpl_toolkits.mplot3d import Axes3D

def ddos_savings_3d_from_csv(csv_file, k=0.0006, gamma=0.005):
    """
    Reads a CSV file and plots a 3D DDoS savings visualization.
    CSV must contain columns: 'devices', 'strength', 'time'
    """
    # Load CSV
    df = pd.read_csv(csv_file)
    
    # Extract values
    D_vals = df['devices'].values
    S_vals = df['strength'].values
    t_vals = df['time'].values
    
    # Compute savings
    inst_savings = k * D_vals * S_vals * np.exp(-gamma * t_vals)
    cum_savings = inst_savings * t_vals
    
    # Plotting
    fig = plt.figure(figsize=(10,7))
    ax = fig.add_subplot(111, projection='3d')
    ax.scatter(D_vals, S_vals, cum_savings, s=80, color='red')
    
    ax.set_xlabel("Devices Blocked (count)")
    ax.set_ylabel("Attack Strength (req/sec)")
    ax.set_zlabel("Cumulative Savings (USD)")
    ax.set_title("DDoS Detection & Cost Savings Model")
    
    for i in range(len(D_vals)):
        ax.text(D_vals[i], S_vals[i], cum_savings[i],
                f"D={D_vals[i]}, S={S_vals[i]}, T={t_vals[i]}\n${cum_savings[i]:.2f}",
                fontsize=8)
    
    plt.tight_layout()
    plt.show()

# ==== Usage ==== #
if __name__ == "__main__":
    ddos_savings_3d_from_csv("savingDataSet.csv")
