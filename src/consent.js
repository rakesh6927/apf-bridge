// Pure helpers for the consent card (tested with `node --test`).

export function canAlways(card, anyDevice, anyPackage) {
  if (!card.can_always || card.destructive) return false;
  // A rule may not cover every package on every device.
  const device = anyDevice || !card.udid;
  const pkg = anyPackage || !card.package;
  return !(device && pkg);
}

export function answer(choice, anyDevice = false, anyPackage = false) {
  return choice === "always"
    ? { choice, any_device: anyDevice, any_package: anyPackage }
    : { choice };
}

export function secondsLeft(shownAt, timeoutMs, now) {
  return Math.max(0, Math.ceil((shownAt + timeoutMs - now) / 1000));
}
