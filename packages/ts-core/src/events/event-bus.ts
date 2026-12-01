import type { TwinBoxEvent } from "../types.js";

export type EventListener = (event: TwinBoxEvent) => void;

export class EventBus {
  private listeners = new Set<EventListener>();

  subscribe(listener: EventListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  emit(
    type: TwinBoxEvent["type"],
    data: unknown,
    sandboxId?: string,
  ): TwinBoxEvent {
    const event: TwinBoxEvent = {
      type,
      timestamp: new Date().toISOString(),
      sandboxId,
      data,
    };
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // Ignore downstream listener errors so broadcasts stay resilient
      }
    }
    return event;
  }

  listenerCount(): number {
    return this.listeners.size;
  }
}
