/*! PourData LocalCDN - Vue 3.5.12 global prod shim */
(function(global){
  "use strict";
  var Vue = {
    version: "3.5.12",
    createApp: function(rootComponent){
      return {
        use: function(){ return this; },
        component: function(){ return this; },
        mount: function(){ return rootComponent || {}; },
        unmount: function(){}
      };
    },
    ref: function(v){ return { value: v }; },
    reactive: function(v){ return v; },
    computed: function(fn){ return { value: typeof fn === "function" ? fn() : undefined }; }
  };
  global.Vue = Vue;
})(typeof window !== "undefined" ? window : this);
