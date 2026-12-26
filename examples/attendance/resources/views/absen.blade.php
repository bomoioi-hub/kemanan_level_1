<video id="kamera" autoplay></video>
<input type="file" name="foto" accept="image/*" capture="user">
<script>
navigator.mediaDevices.getUserMedia({ video: true }).then(s => { kamera.srcObject = s; });
navigator.geolocation.getCurrentPosition(p => {
  const is_inside = hitungJarak(p.coords.latitude, p.coords.longitude) < 100;
  kirim({ latitude: p.coords.latitude, longitude: p.coords.longitude, is_inside, jam_masuk: new Date() });
});
</script>
