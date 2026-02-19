import pandas as pd 
print("Log Monitoring System Starated...\n")

# Load CSV file 
data = pd.read_csv("login_logs.csv")

print("Login Data Loaded successfully\n")
print(data)

print("\n========== SECURITY ANALYTICS REPORT ==========\n")

# Total login attempts
total_logins = len(data)

# Total failed attempts
total_failed = len(data[data["status"] == "Failed"])

# Failure rate
failure_rate = (total_failed / total_logins) * 100

# Most targeted user (highest failed attempts)
failed_counts = data[data["status"] == "Failed"].groupby("username").size()
most_targeted_user = failed_counts.idxmax()
most_targeted_count = failed_counts.max()

# Most suspicious IP
ip_failed_counts = data[data["status"] == "Failed"].groupby("ip_address").size()
most_suspicious_ip = ip_failed_counts.idxmax()
most_suspicious_ip_count = ip_failed_counts.max()

# Print KPIs
print(f"Total Login Attempts: {total_logins}")
print(f"Total Failed Attempts: {total_failed}")
print(f"Failure Rate: {failure_rate:.2f}%")
print(f"Most Targeted User: {most_targeted_user} ({most_targeted_count} failed attempts)")
print(f"Most Suspicious IP: {most_suspicious_ip} ({most_suspicious_ip_count} failed attempts)")


#Filter Failed Logins

failed_logins = data[data["status"]=="Failed"]

print("\n Failed Login Records:")
print(failed_logins)

#Count Failed Attempts per user
failed_counts = failed_logins.groupby("username").size()

print("\n Failed Login per user :")
print(failed_logins)

#Detect suspicious user

suspicious_user = False 

for user, count in failed_counts.items():
    if count > 3:
        print(f"ALERT: {user} has found {count} failed login attempts!")
        suspicious_user = True
if not suspicious_user:
    print("No suspicious activity found.")

print("\n checking for unusuall times..")

for index, row in data.iterrows():
    hour = int(row["login_time"].split(":")[0])

    if hour >= 0 and hour <= 5:
        print(f"ALERT : {row["username"]}logged in at unusual time ({row["login_time"]})")

# Suspicious ip address...
print("\n checking for Suspicious IPAddress...")

#Filter failed logins..
failed_ip_data = data[data["status"]=="Failed"]

# count failed attempts per id 
ip_failed_count = failed_ip_data.groupby("ip_address").size()

for ip, count in ip_failed_count.items():
    if count > 3:
        print(f"ALERT : IP {ip} has {count} failed login attempts!")
import matplotlib.pyplot as plt

# Failed attempts per user
failed_counts = data[data["status"] == "Failed"].groupby("username").size()

plt.figure()
failed_counts.plot(kind="bar")
plt.title("Failed Login Attempts per User")
plt.xlabel("Username")
plt.ylabel("Number of Failed Attempts")
plt.show()

import matplotlib.pyplot as plt

# Failed attempts per user
failed_counts = data[data["status"] == "Failed"].groupby("username").size()

plt.figure()
failed_counts.plot(kind="bar")
plt.title("Failed Login Attempts per User")
plt.xlabel("Username")
plt.ylabel("Number of Failed Attempts")
plt.xticks(rotation=0)
plt.show()

# Failed attempts per IP
ip_failed_counts = data[data["status"] == "Failed"].groupby("ip_address").size()

plt.figure()
ip_failed_counts.plot(kind="bar")
plt.title("Failed Login Attempts per IP")
plt.xlabel("IP Address")
plt.ylabel("Number of Failed Attempts")
plt.xticks(rotation=45)
plt.show()

# Extract hour
data["hour"] = data["login_time"].str.split(":").str[0].astype(int)

login_by_hour = data.groupby("hour").size()

plt.figure()
login_by_hour.plot(kind="line")
plt.title("Login Activity by Hour")
plt.xlabel("Hour of Day")
plt.ylabel("Number of Logins")
plt.show()

# some insights for bettter understanding

print("\n========== INSIGHT SUMMARY ==========\n")

# Insight 1: High failure rate
if failure_rate > 50:
    print("⚠ High failure rate detected. Possible brute force attack activity.")
else:
    print("Login failure rate is within normal limits.")

# Insight 2: Most targeted user
print(f"The most targeted account is '{most_targeted_user}' with {most_targeted_count} failed attempts.")

# Insight 3: Most suspicious IP
print(f"Most failed attempts originated from IP address {most_suspicious_ip}.")

# Insight 4: Night activity detection
night_logins = data[(data["hour"] >= 0) & (data["hour"] <= 5)]

if len(night_logins) > 0:
    print("Unusual login activity detected during early morning hours (12 AM - 5 AM).")
else:
    print("No unusual night-time login activity detected.")

print("\n========== END OF REPORT ==========")
