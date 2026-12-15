const { defineConfig } = require('@vue/cli-service')

module.exports = defineConfig({
  configureWebpack: require('../../shared/ip-region/webpack.cjs'),
  transpileDependencies: true,
  productionSourceMap: false,
  publicPath: process.env.NODE_ENV === 'production' ? '' : '/',
  devServer: {
    host: '0.0.0.0',
    port: 8082,
    headers: {
      'Access-Control-Allow-Origin': '*',
    },
  },
})
