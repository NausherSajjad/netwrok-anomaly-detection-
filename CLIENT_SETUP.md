# 🚀 **Client Setup Guide - NSA Network Security Analyzer**

## 📁 **Quick Setup for Your Current Folder**

### **Step 1: Change Your Data Path**

**You only need to change ONE line in the docker-compose file:**

Edit `NSA/standalone_training/docker-compose.live.yml`:

```yaml
volumes:
  - /path/to/your/zeek/logs:/data  # ← CHANGE THIS LINE ONLY
  - ./trained_models:/app/trained_models
  - ./detection_results:/app/detection_results
  - ./comprehensive_thresholds.json:/app/comprehensive_thresholds.json
```

### **Step 2: Examples for Different Locations**

**If your current folder is at:**
- `/opt/zeek/logs/current` → Change to `/opt/zeek/logs:/data`
- `/var/log/zeek/current` → Change to `/var/log/zeek:/data`
- `/home/user/network-logs/current` → Change to `/home/user/network-logs:/data`
- `/data/zeek/current` → Change to `/data/zeek:/data`

### **Step 3: Run Live Detection**

```bash
cd /path/to/NSA/standalone_training
sudo docker-compose -f docker-compose.live.yml up --build
```

## 🎯 **That's It!**

- ✅ **Only change the volume mount path** in `docker-compose.live.yml`
- ✅ **The system automatically finds your `current` folder** inside the mounted directory
- ✅ **No other configuration needed**

## 📋 **Complete Example**

**Your setup:**
- Current folder: `/opt/zeek/logs/current`
- NSA folder: `/home/user/NSA/standalone_training`

**Your docker-compose.live.yml:**
```yaml
version: '3.8'

services:
  nsa-live:
    build: .
    container_name: nsa-live
    volumes:
      - /opt/zeek/logs:/data  # ← Your Zeek logs directory
      - ./trained_models:/app/trained_models
      - ./detection_results:/app/detection_results
      - ./comprehensive_thresholds.json:/app/comprehensive_thresholds.json
    environment:
      - PYTHONUNBUFFERED=1
      - LIVE_DETECT=true
      - CURRENT_FOLDER=/data/current  # ← Automatically finds /opt/zeek/logs/current
    restart: "no"
```

**Run it:**
```bash
cd /home/user/NSA/standalone_training
sudo docker-compose -f docker-compose.live.yml up --build
```

## 🔍 **Verify It's Working**

```bash
# Check if container is running
sudo docker ps

# View live logs
sudo docker logs -f nsa-live

# Check for anomalies
tail -f detection_results/live_anomalies.log
```

## ❓ **Need Help?**

If you get errors:
1. **Permission denied**: Use `sudo` with docker commands
2. **Path not found**: Make sure your Zeek logs directory exists
3. **No current folder**: Ensure there's a `current` folder in your Zeek logs directory

**That's all you need to know!** 🎉 