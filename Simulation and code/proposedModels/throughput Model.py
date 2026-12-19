import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

# User-defined parameters for the model
B = 100          # Bandwidth in Mbps
alpha = 0.0001   # Impact factor per attacking device
beta = 0.01      # Impact factor per attack flow

# ======== Load input CSV file ========
input_file = "throughputdataset.csv"  # <-- change to your filename
df = pd.read_csv(input_file)

# Check that expected column names exist
required_columns = {"t", "Nd", "Na"}
if not required_columns.issubset(df.columns):
    raise Exception(f"Input CSV must contain columns: {required_columns}")

# ======== Compute Throughput by model T(t) = B * exp(-α*Nd) * exp(-β*Na) ========
df["Throughput"] = B * np.exp(-alpha * df["Nd"]) * np.exp(-beta * df["Na"])

# ======== Plot graph ========
plt.figure(figsize=(10, 5))
plt.plot(df["t"], df["Throughput"], linewidth=2)
plt.title("Throughput vs Time (DDoS Impact Model)")
plt.xlabel("Time t")
plt.ylabel("Throughput (Mbps)")
plt.grid(True)
plt.show()
