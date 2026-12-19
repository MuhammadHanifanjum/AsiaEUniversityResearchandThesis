import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from matplotlib.ticker import MaxNLocator

# =============================================
# 1. Radar Chart (Multi-Metric Comparison)
# =============================================
def plot_radar_chart():
    # Data
    categories = ['Accuracy', 'FPR', 'Throughput', 'Energy', 'Latency']
    labels = np.array(categories)
    stats_BIN = np.array([0.981, 0.011, 0.92, 0.85, 0.95])
    stats_IDPS = np.array([0.953, 0.023, 0.68, 0.65, 0.82])
    stats_Honeypot = np.array([0.723, 0.068, 0.29, 0.42, 0.35])
    
    # Normalize for radar chart (if not already 0-1)
    angles = np.linspace(0, 2*np.pi, len(categories), endpoint=False)
    stats_BIN = np.concatenate((stats_BIN, [stats_BIN[0]]))
    stats_IDPS = np.concatenate((stats_IDPS, [stats_IDPS[0]]))
    stats_Honeypot = np.concatenate((stats_Honeypot, [stats_Honeypot[0]]))
    angles = np.concatenate((angles, [angles[0]]))
    
    # Plot
    fig = plt.figure(figsize=(8, 8))
    ax = fig.add_subplot(111, polar=True)
    ax.plot(angles, stats_BIN, 'b-o', linewidth=2, label='BIN', markersize=8)
    ax.plot(angles, stats_IDPS, 'r--s', linewidth=2, label='IDPS', markersize=8)
    ax.plot(angles, stats_Honeypot, 'g-.d', linewidth=2, label='Honeypot', markersize=8)
    ax.fill(angles, stats_BIN, 'b', alpha=0.1)
    ax.fill(angles, stats_IDPS, 'r', alpha=0.1)
    
    # Customize
    ax.set_thetagrids(angles[:-1] * 180/np.pi, labels)
    ax.set_ylim(0, 1)
    ax.yaxis.set_major_locator(MaxNLocator(5))
    plt.title('Multi-Metric Framework Comparison', pad=20)
    plt.legend(loc='upper right', bbox_to_anchor=(1.3, 1.1))
    plt.tight_layout()
    plt.savefig('radar_comparison.png', dpi=300, bbox_inches='tight')
    plt.close()

# =============================================
# 2. Bar Graph (Energy Consumption)
# =============================================
def plot_energy_bars():
    # Data with error margins
    frameworks = ['BIN', 'IDPS', 'Honeypot']
    energy = [0.153, 0.284, 0.423]
    errors = [0.008, 0.012, 0.015]
    
    # Plot
    plt.figure(figsize=(8, 5))
    bars = plt.bar(frameworks, energy, 
                  color=['#1f77b4', '#ff7f0e', '#2ca02c'],
                  yerr=errors,
                  capsize=10,
                  width=0.6)
    
    # Customize
    plt.ylabel('Energy per Request (Joules)', fontsize=12)
    plt.title('Energy Efficiency Comparison', pad=15)
    
    # Add value labels
    for bar in bars:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height,
                f'{height:.3f}',
                ha='center', va='bottom')
    
    plt.grid(axis='y', alpha=0.3)
    plt.savefig('energy_comparison.png', dpi=300, bbox_inches='tight')
    plt.close()

# =============================================
# 3. Line Graph (Throughput Degradation)
# =============================================
def plot_throughput_degradation():
    # Simulated data
    time = np.arange(0, 60, 0.5)
    bin_throughput = 9500 - 20*time + np.random.normal(0, 50, len(time))
    idps_throughput = 7200 - 45*time + np.random.normal(0, 70, len(time))
    honeypot_throughput = 3100 - 30*time + np.random.normal(0, 100, len(time))
    
    # Plot
    plt.figure(figsize=(10, 6))
    plt.plot(time, bin_throughput, 'b-', linewidth=2, label='BIN')
    plt.plot(time, idps_throughput, 'r--', linewidth=2, label='IDPS')
    plt.plot(time, honeypot_throughput, 'g-.', linewidth=2, label='Honeypot')
    
    # Customize
    plt.xlabel('Attack Duration (seconds)', fontsize=12)
    plt.ylabel('Requests Processed per Second', fontsize=12)
    plt.title('Throughput Degradation Under Sustained Attack', pad=15)
    plt.legend()
    plt.grid(True, alpha=0.3)
    
    # Add performance markers
    plt.annotate('BIN Stability', xy=(30, 8000), xytext=(10, 8500),
                arrowprops=dict(facecolor='black', shrink=0.05))
    
    plt.savefig('throughput_degradation.png', dpi=300, bbox_inches='tight')
    plt.close()

# =============================================
# Generate All Graphs
# =============================================
if __name__ == "__main__":
    # Set style
    sns.set_style("whitegrid")
    plt.rcParams['font.family'] = 'Times New Roman'
    plt.rcParams['axes.labelsize'] = 12
    
    plot_radar_chart()
    plot_energy_bars()
    plot_throughput_degradation()
    
    print("Graphs generated successfully:")
    print("- radar_comparison.png")
    print("- energy_comparison.png")
    print("- throughput_degradation.png")