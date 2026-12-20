#!/system/bin/sh
# Runs as root (kernel usermodehelper) after modprobe_path is repointed here.
id > /data/local/tmp/rootproof 2>&1
echo 0 > /sys/fs/selinux/enforce 2>/dev/null
echo "enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)" >> /data/local/tmp/rootproof 2>&1
cp /system/bin/sh /data/local/tmp/su 2>>/data/local/tmp/rootproof
chmod 6755 /data/local/tmp/su 2>>/data/local/tmp/rootproof
echo "su=$(ls -l /data/local/tmp/su 2>&1)" >> /data/local/tmp/rootproof
