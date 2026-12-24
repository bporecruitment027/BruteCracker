package com.brutecracker.app;

import java.util.Iterator;

/** Creates a fresh candidate iterator per job run. */
public interface CandidateFactory {
    Iterator<String> create();
}
