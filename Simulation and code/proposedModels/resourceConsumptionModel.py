import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from mpl_toolkits.mplot3d import Axes3D
import numpy as np

# ================================
# Load Dataset
# ================================
df = pd.read_csv("resource_consumption_dataset_heterogeneous.csv")

print("Dataset Shape:", df.shape)
print("\nSummary Statistics:\n", df.describe())

# ================================
# 1. Distribution of Overhead
# ================================
plt.figure(figsize=(8, 5))
sns.histplot(df["C(t)_overhead"], bins=30, kde=True, color="royalblue")
plt.xlabel("C(t) Overhead")
plt.ylabel("Frequency")
plt.title("Distribution of Computational Overhead")
plt.tight_layout()
plt.savefig("overhead_distribution.png", dpi=300)
plt.show()

# ================================
# 2. Scatter Plot: Devices vs Overhead
# ================================
plt.figure(figsize=(8, 5))
sns.scatterplot(x="D(t)_devices", y="C(t)_overhead", data=df, alpha=0.6)
plt.xlabel("Number of Devices D(t)")
plt.ylabel("Overhead C(t)")
plt.title("Overhead vs Connected Devices")
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig("overhead_vs_devices.png", dpi=300)
plt.show()

# ================================
# 3. Scatter Plot: Attack Strength vs Overhead
# ================================
plt.figure(figsize=(8, 5))
sns.scatterplot(x="S(t)_requests_per_sec", y="C(t)_overhead", data=df, alpha=0.6, color="darkred")
plt.xlabel("Attack Strength S(t) [requests/sec]")
plt.ylabel("Overhead C(t)")
plt.title("Overhead vs Attack Strength")
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig("overhead_vs_attack.png", dpi=300)
plt.show()

# ================================
# 4. 3D Surface Plot: D(t), S(t) vs C(t)
# ================================
fig = plt.figure(figsize=(10, 7))
ax = fig.add_subplot(111, projection='3d')

ax.scatter(df["D(t)_devices"], df["S(t)_requests_per_sec"], df["C(t)_overhead"],
           c=df["C(t)_overhead"], cmap="viridis", alpha=0.7)

ax.set_xlabel("Devices D(t)")
ax.set_ylabel("Attack Strength S(t)")
ax.set_zlabel("Overhead C(t)")
ax.set_title("3D Visualization of Resource Consumption")
plt.tight_layout()
plt.savefig("3d_overhead_plot.png", dpi=300)
plt.show()
