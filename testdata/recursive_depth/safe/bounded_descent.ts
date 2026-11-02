class Parser {
  public parse(tokens: string[], depth: number = 0, maxDepth: number = 1000): string[] {
    if (depth > maxDepth) {
      throw new Error("nested too deeply");
    }
    if (tokens[0] === "(") {
      return this.parse(tokens.slice(1), depth + 1, maxDepth);
    }
    return tokens;
  }
}

export { Parser };
