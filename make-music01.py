#!/usr/bin/env python3

import os
import numpy as np
import soundfile as sf

SAMPLE_RATE = 44100
DURATION = 15.0  # długość każdego utworu w sekundach
OUTPUT_DIR = "utwory_flac"

# 12 różnych konfiguracji: (nazwa, tempo_bpm, skala_interwały_od_c4, typ_fali, barwa_melodii_hz_cutoff)
PRESETS = [
	("01_chill_lofi", 82, [0, 3, 5, 7, 10, 12], "sine", 1400),
	("02_energetic_synth", 128, [0, 2, 4, 7, 9, 12], "saw", 2600),
	("03_minor_groove", 104, [0, 2, 3, 7, 8, 12], "triangle", 1900),
	("04_upbeat_pop", 118, [0, 2, 4, 5, 7, 9, 11, 12], "triangle", 2800),
	("05_dark_techno", 134, [0, 1, 5, 7, 8, 12], "saw", 1500),
	("06_ambient_pulse", 74, [0, 4, 7, 11, 14, 16], "sine", 1100),
	("07_funk_bounce", 110, [0, 3, 5, 6, 7, 10, 12], "square", 2100),
	("08_retro_arcade", 142, [0, 4, 7, 12, 14, 16], "square", 3200),
	("09_deep_dub", 92, [0, 3, 7, 10, 12, 15], "sine", 1250),
	("10_bright_marimba_like", 124, [0, 2, 5, 7, 9, 12], "sine", 3000),
	("11_halftime_drift", 88, [0, 2, 3, 5, 7, 10, 12], "triangle", 1600),
	("12_fast_break", 150, [0, 3, 5, 7, 10, 12, 15], "saw", 2500),
]


def midi_to_freq(midi_note: float) -> float:
	return 440.0 * (2.0 ** ((midi_note - 69.0) / 12.0))


def osc(phase: np.ndarray, wave_type: str) -> np.ndarray:
	if wave_type == "sine":
		return np.sin(2.0 * np.pi * phase)
	if wave_type == "triangle":
		return 2.0 * np.abs(2.0 * (phase - np.floor(phase + 0.5))) - 1.0
	if wave_type == "square":
		return np.where((phase % 1.0) < 0.5, 1.0, -1.0)
	if wave_type == "saw":
		return 2.0 * (phase - np.floor(phase + 0.5))
	return np.sin(2.0 * np.pi * phase)


def one_pole_lowpass(signal: np.ndarray, cutoff_hz: float, sr: int = SAMPLE_RATE) -> np.ndarray:
	if cutoff_hz <= 0 or cutoff_hz >= sr * 0.49:
		return signal
	rc = 1.0 / (2.0 * np.pi * cutoff_hz)
	dt = 1.0 / sr
	alpha = dt / (rc + dt)
	out = np.empty_like(signal)
	y = 0.0
	for i, x in enumerate(signal):
		y = y + alpha * (x - y)
		out[i] = y
	return out


def synth_kick(length: int, sr: int = SAMPLE_RATE) -> np.ndarray:
	t = np.arange(length, dtype=np.float64) / sr
	env = np.exp(-t * 18.0)
	freq = 55.0 + 95.0 * np.exp(-t * 35.0)
	phase = np.cumsum(freq) / sr
	return np.sin(2.0 * np.pi * phase) * env * 0.85


def synth_snare(length: int, rng: np.random.Generator, sr: int = SAMPLE_RATE) -> np.ndarray:
	t = np.arange(length, dtype=np.float64) / sr
	noise = rng.standard_normal(length)
	noise_env = np.exp(-t * 26.0)
	body = np.sin(2.0 * np.pi * (180.0 * np.exp(-t * 20.0)) * t) * np.exp(-t * 30.0) * 0.4
	hp = noise - one_pole_lowpass(noise, 900.0, sr)
	return (hp * noise_env * 0.65 + body)


def synth_hat(length: int, rng: np.random.Generator, open_hat: bool = False, sr: int = SAMPLE_RATE) -> np.ndarray:
	t = np.arange(length, dtype=np.float64) / sr
	decay = 55.0 if not open_hat else 14.0
	env = np.exp(-t * decay)
	noise = rng.standard_normal(length)
	hp = noise - one_pole_lowpass(noise, 5500.0, sr)
	return hp * env * (0.22 if not open_hat else 0.28)


def render_track(idx: int, name: str, bpm: float, scale: list[int], wave_type: str, cutoff: float) -> np.ndarray:
	rng = np.random.default_rng(1000 + idx * 37)
	total_samples = int(DURATION * SAMPLE_RATE)
	mix = np.zeros(total_samples, dtype=np.float64)

	step_dur = 60.0 / bpm / 2.0  # ósemki
	step_samples = max(1, int(step_dur * SAMPLE_RATE))
	num_steps = int(np.ceil(total_samples / step_samples))

	# Warstwa perkusyjna
	for s in range(num_steps):
		start = s * step_samples
		if start >= total_samples:
			break
		end = min(total_samples, start + int(0.45 * SAMPLE_RATE))
		seg_len = end - start

		step_in_bar = s % 8
		# Stopa: na 0, 4 oraz czasem na 6/7
		if step_in_bar in (0, 4) or (idx % 3 == 0 and step_in_bar == 6):
			mix[start:end] += synth_kick(seg_len)

		# Werbel: na 2 i 6 (lub co 4 kroki w szybszym tempie)
		if step_in_bar in (2, 6):
			mix[start:end] += synth_snare(seg_len, rng)

		# Hi-hat: co krok, z okazjonalnym otwartym hatem
		is_open = (step_in_bar == 7) and (s % 16 == 15)
		mix[start:end] += synth_hat(seg_len, rng, open_hat=is_open)

	# Warstwa melodyczna (sekwencja z wariacjami co 8 kroków)
	root_midi = 60 + ((idx * 2) % 7) - 3
	melody_track = np.zeros(total_samples, dtype=np.float64)
	current_note_idx = 0

	for s in range(num_steps):
		start = s * step_samples
		if start >= total_samples:
			break
		# Czasem nuta trwa 2 ósemki, czasem 1
		dur_steps = 2 if (s % 4 == 0 and rng.random() < 0.45) else 1
		end = min(total_samples, start + int(dur_steps * step_samples))
		n_len = end - start
		if n_len <= 1:
			continue

		# Przerwa w melodii dla dynamiki
		if rng.random() < 0.14:
			continue

		jump = int(rng.choice([-2, -1, 0, 1, 1, 2]))
		current_note_idx = int(np.clip(current_note_idx + jump, 0, len(scale) - 1))
		if s % 8 == 0:
			current_note_idx = 0

		midi_note = root_midi + scale[current_note_idx]
		freq = midi_to_freq(midi_note)

		t = np.arange(n_len, dtype=np.float64) / SAMPLE_RATE
		# Lekki vibrato/glide w wybranych presach
		glide = 1.0 + 0.015 * np.sin(2.0 * np.pi * 5.0 * t) if wave_type in ("sine", "triangle") else 1.0
		phase = np.cumsum(freq * glide) / SAMPLE_RATE

		attack = min(n_len, int(0.012 * SAMPLE_RATE))
		release = min(n_len, int(0.04 * SAMPLE_RATE))
		env = np.ones(n_len, dtype=np.float64)
		if attack > 0:
			env[:attack] = np.linspace(0.0, 1.0, attack)
		if release > 0:
			env[-release:] = np.linspace(1.0, 0.0, release)

		note_sig = osc(phase, wave_type) * env * 0.35
		melody_track[start:end] += note_sig

	melody_track = one_pole_lowpass(melody_track, cutoff, SAMPLE_RATE)
	mix += melody_track

	# Delikatny fade-in i fade-out na początku i końcu 15s utworu
	fade_len = int(0.15 * SAMPLE_RATE)
	mix[:fade_len] *= np.linspace(0.0, 1.0, fade_len)
	mix[-fade_len:] *= np.linspace(1.0, 0.0, fade_len)

	# Normalizacja peak do ~0.89 aby uniknąć przesterów
	peak = np.max(np.abs(mix))
	if peak > 0:
		mix = mix * (0.89 / peak)

	return mix.astype(np.float32)


def main() -> None:
	os.makedirs(OUTPUT_DIR, exist_ok=True)
	for idx, (name, bpm, scale, wave_type, cutoff) in enumerate(PRESETS, start=1):
		audio = render_track(idx, name, bpm, scale, wave_type, cutoff)
		out_path = os.path.join(OUTPUT_DIR, f"{name}.flac")
		sf.write(out_path, audio, SAMPLE_RATE, format="FLAC", subtype="PCM_24")
		print(f"Zapisano: {out_path}")


if __name__ == "__main__":
	main()
