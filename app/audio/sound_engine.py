import queue
import threading
from typing import Optional

import numpy as np
import sounddevice as sd


class SoundEngine:
    """Generate and play stereo tones without blocking packet capture."""

    def __init__(
        self,
        sample_rate: int = 44100,
        volume: float = 0.2,
    ) -> None:
        self.sample_rate = sample_rate
        self.volume = volume

        self._audio_queue: queue.Queue[
            Optional[tuple[np.ndarray, int]]
        ] = queue.Queue()

        self._stop_event = threading.Event()

        self._worker = threading.Thread(
            target=self._audio_worker,
            daemon=True,
        )

        self._worker.start()

    def generate_tone(
        self,
        frequency: float,
        duration: float,
        pan: float = 0.0,
    ) -> np.ndarray:
        """
        Generate a stereo sine-wave tone.

        Parameters:
            frequency:
                Tone frequency in Hertz.

            duration:
                Tone duration in seconds.

            pan:
                Stereo position.

                -1.0 = full left
                 0.0 = center
                 1.0 = full right
        """

        sample_count = int(
            self.sample_rate * duration
        )

        time = np.linspace(
            0,
            duration,
            sample_count,
            endpoint=False,
        )

        waveform = np.sin(
            2 * np.pi * frequency * time
        )

        waveform = waveform * self.volume

        pan = max(
            -1.0,
            min(1.0, pan),
        )

        left_gain = np.sqrt(
            (1.0 - pan) / 2.0
        )

        right_gain = np.sqrt(
            (1.0 + pan) / 2.0
        )

        left_channel = waveform * left_gain
        right_channel = waveform * right_gain

        stereo_waveform = np.column_stack(
            (
                left_channel,
                right_channel,
            )
        )

        return stereo_waveform

    def play_tone(
        self,
        frequency: float,
        duration: float = 0.08,
        pan: float = 0.0,
    ) -> None:
        """
        Queue a stereo tone for playback.

        This method returns immediately so packet
        processing is not blocked by audio playback.
        """

        waveform = self.generate_tone(
            frequency=frequency,
            duration=duration,
            pan=pan,
        )

        self._audio_queue.put(
            (
                waveform,
                self.sample_rate,
            )
        )

    def _audio_worker(self) -> None:
        """Continuously process queued audio events."""

        while not self._stop_event.is_set():
            try:
                audio_item = self._audio_queue.get(
                    timeout=0.1
                )

            except queue.Empty:
                continue

            if audio_item is None:
                self._audio_queue.task_done()
                break

            waveform, sample_rate = audio_item

            try:
                sd.play(
                    waveform,
                    sample_rate,
                    blocking=True,
                )

            finally:
                sd.stop()
                self._audio_queue.task_done()

    def stop(self) -> None:
        """Stop the audio worker."""

        self._stop_event.set()

        self._audio_queue.put(None)

        self._worker.join(timeout=2)

        sd.stop()
