class Parser {
  public parse(n: number, maxN: number = 10): number {
    if (n >= maxN) {
      return n;
    } else {
      return this.parse(n + 1, maxN);
    }
  }
}

export { Parser };
